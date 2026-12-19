package worker

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	rig "github.com/k0sproject/rig/v2"
	"github.com/k0sproject/rig/v2/initsystem"
	"github.com/k0sproject/rig/v2/packagemanager"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"k8s.io/apimachinery/pkg/util/version"
)

const (
	crioAPT         = "apt"
	crioDNF         = "dnf"
	crioPackageName = "cri-o"
	crioAPTPackage  = "apt:cri-o"
)

type crioPackage struct {
	Version        string `toml:"version"`
	PackageVersion string `toml:"package_version"`
	Repository     string `toml:"repository"`
	Key            string `toml:"key"`
}

func readCRIOPackage(files fs.FS, manager string) (crioPackage, error) {
	var declarations map[string]crioPackage
	data, err := fs.ReadFile(files, "node-config/crio.toml")
	if err != nil {
		return crioPackage{}, err
	}
	if _, err = toml.Decode(string(data), &declarations); err != nil {
		return crioPackage{}, err
	}
	d, ok := declarations[manager]
	if !ok || (manager != crioAPT && manager != crioDNF) {
		return d, fmt.Errorf("CRI-O package manager %q is not declared", manager)
	}
	if _, err = version.ParseSemantic(d.Version); err != nil {
		return d, fmt.Errorf("CRI-O target version: %w", err)
	}
	if !strings.HasPrefix(d.PackageVersion, d.Version+"-") || strings.ContainsAny(d.PackageVersion, " \t\n\r=*?[]") {
		return d, fmt.Errorf("invalid CRI-O package version %q", d.PackageVersion)
	}
	for _, p := range []string{d.Repository, d.Key} {
		if !fs.ValidPath(p) || !strings.HasPrefix(p, "files/") {
			return d, fmt.Errorf("invalid CRI-O source path %q", p)
		}
	}
	return d, nil
}

func (d crioPackage) needsInstall(installed string) (bool, error) {
	if installed == "" {
		return true, nil
	}
	match := hostVersionPattern.FindStringSubmatch(installed)
	if len(match) != 2 {
		return false, fmt.Errorf("unrecognized installed CRI-O version %q", installed)
	}
	current, err := version.ParseSemantic(match[1])
	if err != nil {
		return false, err
	}
	target, err := version.ParseSemantic(d.Version)
	if err != nil {
		return false, err
	}
	return current.LessThan(target), nil
}

// ReconcileCRIO is an explicit package-only operation, independent of Kubernetes
// and host enrollment. Rig owns transport, filesystem and package management.
func (r *Runner) ReconcileCRIO(ctx context.Context, n config.Node, address string, apply bool) ([]string, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client, closeConn, err := r.SSH.Rig(ctx, address, n.Auth.Username)
	if err != nil {
		return nil, err
	}
	defer closeConn()
	stop := context.AfterFunc(ctx, closeConn)
	defer stop()
	return r.reconcileCRIO(ctx, client.Sudo(), apply, true)
}

func (r *Runner) reconcileCRIO(ctx context.Context, client *rig.Client, apply, restart bool) ([]string, error) {
	release, err := client.OSRelease()
	if err != nil {
		return nil, err
	}
	manager := ""
	switch {
	case release.ID == "ubuntu" && release.Version == "24.04":
		manager = crioAPT
	case release.ID == "ol" && strings.Split(release.Version, ".")[0] == "9":
		manager = crioDNF
	default:
		return nil, fmt.Errorf("unsupported CRI-O host %s %s", release.ID, release.Version)
	}
	d, err := readCRIOPackage(r.Files, manager)
	if err != nil {
		return nil, err
	}
	host := &hostOps{client: client, fs: client.FS()}
	installed, err := host.command(ctx, nil, "/usr/bin/crio", "--version")
	if err != nil {
		if _, statErr := host.fs.Stat("/usr/bin/crio"); !errors.Is(statErr, fs.ErrNotExist) {
			return nil, fmt.Errorf("inspect installed CRI-O: %w", err)
		}
		installed = ""
	}
	needed, err := d.needsInstall(installed)
	if err != nil {
		return nil, err
	}
	keyTarget := "/usr/share/keyrings/crio.asc"
	if manager == crioDNF {
		keyTarget = "/etc/pki/rpm-gpg/CRIO"
	}
	changes := []string{}
	sources := d.sources(manager)
	for target, source := range sources {
		content, e := fs.ReadFile(r.Files, "node-config/"+source)
		if e != nil {
			return nil, e
		}
		current, e := host.readOptionalCRIOFile(target)
		if e != nil && !errors.Is(e, fs.ErrNotExist) {
			return nil, e
		}
		if string(current) == string(content) {
			continue
		}
		changes = append(changes, target)
		if apply {
			if e = host.fs.MkdirAll(path.Dir(target), 0755); e != nil {
				return nil, e
			}
			if e = host.writeFile(target, content, 0644); e != nil {
				return nil, e
			}
		}
	}
	sort.Strings(changes)
	if !needed {
		return changes, nil
	}
	changes = append(changes, "CRI-O: install "+d.PackageVersion+" using "+manager)
	if restart {
		changes = append(changes, "Restart CRI-O; a minor-version change may recreate containers")
	}
	if !apply {
		return changes, nil
	}
	return changes, host.installCRIOPackage(ctx, d, manager, keyTarget, restart)
}

func (host *hostOps) installCRIOPackage(ctx context.Context, d crioPackage, manager, keyTarget string, restart bool) (result error) {
	client := host.client
	var err error
	pm := packagemanager.NewApt(client)
	if manager == crioDNF {
		pm = packagemanager.NewDnf(client)
	}
	install := []string{"cri-o=" + d.PackageVersion, "--allow-change-held-packages", "--no-install-recommends"}
	restore := func() error { return nil }
	if manager == crioAPT {
		restore, err = host.suppressPackageServices()
		if err != nil {
			return err
		}
	} else {
		// Import the source-controlled signing key before DNF's noninteractive run.
		if _, err = host.command(ctx, nil, "rpm", "--import", keyTarget); err != nil {
			return err
		}
		install = []string{"cri-o-" + d.PackageVersion, "--setopt=tsflags=noscripts"}
	}
	defer func() { result = errors.Join(result, restore()) }()
	originalConfig, configErr := host.readOptionalCRIOFile("/etc/crio/crio.conf")
	if configErr != nil && !errors.Is(configErr, fs.ErrNotExist) {
		return configErr
	}
	if err = pm.Update(ctx); err != nil {
		return err
	}
	if err = pm.Install(ctx, install...); err != nil {
		return err
	}
	// Upstream RPMs omit the Oracle main config; preserve its existing settings.
	if configErr == nil {
		if err = host.writeFile("/etc/crio/crio.conf", originalConfig, 0644); err != nil {
			return err
		}
	}
	if err = restore(); err != nil {
		return err
	}
	restore = func() error { return nil }
	if restart {
		serviceManager, e := client.ServiceManager()
		if e != nil {
			return e
		}
		if reload, ok := serviceManager.(initsystem.ServiceManagerReloader); ok {
			if e = reload.DaemonReload(ctx, client); e != nil {
				return e
			}
		}
		service, e := client.Service("crio")
		if e != nil {
			return e
		}
		if e = service.Restart(ctx); e != nil {
			return e
		}
		// Re-register a managed validator without removing the required-plugin gate.
		if _, e = host.fs.Stat("/etc/imageguard/enabled"); e == nil {
			agent, e := client.Service("imageguard-agent")
			if e != nil {
				return e
			}
			if e = agent.Restart(ctx); e != nil {
				return e
			}
		}
	}
	running, err := host.command(ctx, nil, "/usr/bin/crio", "--version")
	if err != nil {
		return err
	}
	if needed, err := d.needsInstall(running); err != nil || needed {
		return fmt.Errorf("CRI-O package did not reach %s: %s (%v)", d.Version, running, err)
	}
	return nil
}

func (h *hostOps) suppressPackageServices() (func() error, error) {
	const target = "/usr/sbin/policy-rc.d"
	original, err := h.readOptionalCRIOFile(target)
	present := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	mode := fs.FileMode(0755)
	if present {
		info, e := h.fs.Stat(target)
		if e != nil {
			return nil, e
		}
		mode = info.Mode().Perm()
	}
	if err = h.writeFile(target, []byte("#!/bin/sh\nexit 101\n"), 0755); err != nil {
		return nil, err
	}
	return func() error {
		if present {
			return h.writeFile(target, original, mode)
		}
		err := h.fs.Remove(target)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}, nil
}

// stagedNodeConfig maps source paths to the existing staged host declaration.
type stagedNodeConfig struct{ fs.FS }

func (s stagedNodeConfig) Open(name string) (fs.File, error) {
	if !strings.HasPrefix(name, "node-config/") {
		return nil, fs.ErrNotExist
	}
	return s.FS.Open(hostRoot + "/" + strings.TrimPrefix(name, "node-config/"))
}

func retainNewerCRIO(info Inspection, wanted map[string]string) {
	current, e := version.ParseGeneric(info.Versions[componentCRIO])
	if e != nil {
		return
	}
	target, e := version.ParseGeneric(wanted[componentCRIO])
	if e != nil {
		return
	}
	if target.LessThan(current) {
		wanted[componentCRIO] = info.Versions[componentCRIO]
		if pkg := info.Versions[crioAPTPackage]; pkg != "" && wanted[crioAPTPackage] != "" {
			wanted[crioAPTPackage] = pkg
		}
	}
}

func (d crioPackage) sources(manager string) map[string]string {
	if manager == crioDNF {
		return map[string]string{"/etc/yum.repos.d/crio.repo": d.Repository, "/etc/pki/rpm-gpg/CRIO": d.Key}
	}
	return map[string]string{"/etc/apt/sources.list.d/crio.list": d.Repository, "/usr/share/keyrings/crio.asc": d.Key}
}

func (h *hostOps) readOptionalCRIOFile(name string) ([]byte, error) {
	// Rig's Stat normalizes a missing remote file; its ReadFile returns the command error.
	if _, err := h.fs.Stat(name); err != nil {
		return nil, err
	}
	return h.fs.ReadFile(name)
}
