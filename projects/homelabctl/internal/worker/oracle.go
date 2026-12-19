package worker

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"
)

type oracleDeclaration struct {
	Packages map[string]string `toml:"packages"`
}

func readOracleDeclaration(files fs.FS) (oracleDeclaration, error) {
	var d oracleDeclaration
	b, err := fs.ReadFile(files, "node-config/oracle.toml")
	if err != nil {
		return d, err
	}
	if _, err = toml.Decode(string(b), &d); err != nil {
		return d, err
	}
	if crio, err := readCRIOPackage(files, crioAPT); err == nil {
		d.Packages["cri-o"] = crio.PackageVersion
	} else if !errors.Is(err, fs.ErrNotExist) {
		return d, err
	}
	for _, name := range []string{"oci-oke-node-all-1.37.0", "kubelet-1.37.0", "cri-o", "runc", "crictl"} {
		if d.Packages[name] == "" {
			return d, fmt.Errorf("Oracle worker package %s needs an exact version", name)
		}
	}
	for name, v := range d.Packages {
		if strings.ContainsAny(name+v, " \t\r\n=*") || v == "latest" || v == "" {
			return d, fmt.Errorf("invalid Oracle package pin %q=%q", name, v)
		}
	}
	return d, nil
}

func (h *hostOps) installOraclePackages(ctx context.Context) (result error) {
	data, err := h.fs.ReadFile(hostRoot + "/oracle.toml")
	if err != nil {
		return err
	}
	var d oracleDeclaration
	if _, err = toml.Decode(string(data), &d); err != nil {
		return err
	}
	if _, e := h.fs.Stat(hostRoot + "/crio.toml"); e == nil {
		delete(d.Packages, "cri-o")
	} else if !errors.Is(e, fs.ErrNotExist) {
		return e
	}
	release, err := h.fs.ReadFile("/etc/os-release")
	if err != nil {
		return err
	}
	if !strings.Contains(string(release), "ID=ubuntu\n") || !strings.Contains(string(release), `VERSION_ID="24.04"`) {
		return fmt.Errorf("Oracle worker packages require Ubuntu 24.04")
	}
	arch, err := h.command(ctx, nil, "dpkg", "--print-architecture")
	if err != nil {
		return err
	}
	if arch != "amd64" && arch != "arm64" {
		return fmt.Errorf("unsupported Oracle worker architecture %s", arch)
	}
	repository, err := h.fs.ReadFile(hostRoot + "/files/oke.list")
	if err != nil {
		return err
	}
	if err = h.writeFile("/etc/apt/sources.list.d/oke.list", repository, 0644); err != nil {
		return err
	}
	var names, args []string
	for name, v := range d.Packages {
		names = append(names, name)
		args = append(args, name+"="+v)
	}
	sort.Strings(names)
	sort.Strings(args)
	needed := false
	for _, name := range names {
		v, e := h.command(ctx, nil, "dpkg-query", "-W", "-f=${Version} ${db:Status-Status}", name)
		if e != nil || v != d.Packages[name]+" installed" {
			needed = true
		}
	}
	if _, err = h.command(ctx, nil, "systemctl", "mask", "oke.service"); err != nil {
		return err
	}
	if err = h.fs.Remove("/etc/systemd/system/kubelet.service.d/10-args.conf"); err != nil && !os.IsNotExist(err) {
		return err
	}
	if !needed {
		return nil
	}

	// Package hooks must not start a partially configured kubelet/runtime.
	policy := "/usr/sbin/policy-rc.d"
	var old []byte
	info, readErr := h.fs.Stat(policy)
	var oldMode fs.FileMode = 0755
	if readErr == nil {
		oldMode = info.Mode().Perm()
		old, err = h.fs.ReadFile(policy)
		if err != nil {
			return err
		}
	} else if !os.IsNotExist(readErr) {
		return readErr
	}

	if err = h.writeFile(policy, []byte("#!/bin/sh\nexit 101\n"), 0755); err != nil {
		return err
	}
	defer func() {
		if readErr == nil {
			if e := h.writeFile(policy, old, oldMode); e != nil {
				result = errors.Join(result, fmt.Errorf("restore %s: %w", policy, e))
			}
		} else {
			if e := h.fs.Remove(policy); e != nil && !os.IsNotExist(e) {
				result = errors.Join(result, fmt.Errorf("remove temporary %s: %w", policy, e))
			}
		}
	}()
	if _, err = h.command(ctx, nil, "apt-get", "update"); err != nil {
		return err
	}
	install := append([]string{"install", "-y", "--no-install-recommends", "--allow-change-held-packages"}, args...)
	if _, err = h.command(ctx, []string{"DEBIAN_FRONTEND=noninteractive"}, "apt-get", install...); err != nil {
		return err
	}
	if _, err = h.command(ctx, nil, "apt-mark", append([]string{"hold"}, names...)...); err != nil {
		return err
	}
	// The node-client package supplies this drop-in for its own bootstrap, not ours.
	if err = h.fs.Remove("/etc/systemd/system/kubelet.service.d/10-args.conf"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (h *hostOps) configureOracleRuntime(ctx context.Context) error {
	for _, path := range []string{"/etc/cni/net.d/100-crio-bridge.conf", "/etc/cni/net.d/200-loopback.conf"} {
		if err := h.fs.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	entries, err := h.fs.ReadDir("/usr/lib/cni")
	if err != nil {
		return err
	}
	if err = h.fs.MkdirAll("/opt/cni/bin", 0755); err != nil {
		return err
	}
	// Multus' existing configuration searches /opt/cni/bin. Expose the
	// dpkg-owned standard plugins there without replacing Cilium or Multus.
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == "loopback" {
			if _, e := h.command(ctx, nil, "test", "-x", "/opt/cni/bin/loopback"); e == nil {
				continue
			}
		}
		if err = h.replaceLink(ctx, "/usr/lib/cni/"+name, "/opt/cni/bin/"+name); err != nil {
			return err
		}
	}
	for _, name := range []string{"macvlan", "host-local", "loopback"} {
		if _, err = h.command(ctx, nil, "test", "-x", "/opt/cni/bin/"+name); err != nil {
			return err
		}
	}

	// Preserve DNS and enrollment-specific settings on existing workers.
	path := "/var/lib/kubelet/config.yaml"
	data, err := h.fs.ReadFile(path)
	if err != nil {
		return err
	}
	var settings map[string]any
	if err = yaml.Unmarshal(data, &settings); err != nil {
		return err
	}
	settings["containerRuntimeEndpoint"] = "unix:///run/crio/crio.sock"
	data, err = yaml.Marshal(settings)
	if err != nil {
		return err
	}
	return h.writeFile(path, data, 0644)
}
