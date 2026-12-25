package hostupdate

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/inventory"
)

type runner func(string, ...string) ([]byte, error)

// edgeConfig describes a host outside the cluster. Only the ingress edge has a
// tunnel and an ingress service.
type edgeConfig struct {
	Name, Model, Architecture, Image, KairosMinor, Timezone, Window, WireguardInterface, IngressService string
	Enabled                                                                                             bool
}

func (c edgeConfig) inWindow(now time.Time) bool {
	w := inventory.Window{Timezone: c.Timezone, Worker: c.Window}
	return c.Enabled && w.Contains(now, false)
}

// index reports whether the image has exactly the platform of this host.
func (p profile) index(raw []byte) bool {
	var index struct {
		Manifests []struct {
			Digest   string
			Platform struct{ OS, Architecture string }
		}
	}
	if json.Unmarshal(raw, &index) != nil {
		return false
	}
	found := false
	for _, m := range index.Manifests {
		if m.Platform.OS == "unknown" && m.Platform.Architecture == "unknown" {
			continue
		}
		if found || m.Platform.OS != "linux" || m.Platform.Architecture != p.arch || !p.owns(p.repo()+"@"+m.Digest) {
			return false
		}
		found = true
	}
	return found
}

func (j Journal) validStandalone(host profile) bool {
	if !hash.MatchString(j.SlotHash) || j.Installed.Sequence == 0 {
		return false
	}
	p := j.Pending
	return p == nil || host.owns(p.Target.Image) && p.Target.Sequence > j.Installed.Sequence && p.Target.Image != j.Installed.Image && bootID.MatchString(p.BootID) && (p.SlotHash == "" || hash.MatchString(p.SlotHash) && p.SlotHash != j.SlotHash)
}

func (c edgeConfig) verify(ctx context.Context, ref string) (Release, error) {
	host, ok := standalone(c.Image)
	if !ok || !host.owns(ref) {
		return Release{}, blocked
	}
	r, e := verifyProfile(ctx, ref, host)
	if e != nil {
		return Release{}, e
	}
	if _, e = sourceDockerfile(ctx, r, c.KairosMinor, host.variant+"/Dockerfile"); e != nil {
		return Release{}, e
	}
	return r, nil
}

func (c edgeConfig) healthy(run runner) error {
	units := []string{"ssh.service"}
	if c.IngressService != "" {
		units = append(units, c.IngressService)
	}
	for _, unit := range units {
		if _, e := run("systemctl", "is-active", "--quiet", unit); e != nil {
			return blocked
		}
	}
	if c.WireguardInterface == "" {
		return nil
	}
	var links []struct {
		Flags []string
		Link  struct {
			Kind string `json:"info_kind"`
		} `json:"linkinfo"`
	}
	b, e := run("ip", "-j", "-details", "link", "show", "dev", c.WireguardInterface)
	if e != nil || json.Unmarshal(b, &links) != nil || len(links) != 1 || links[0].Link.Kind != "wireguard" || !slices.Contains(links[0].Flags, "UP") {
		return blocked
	}
	routes, e := run("ip", "route", "show", "dev", c.WireguardInterface)
	if e != nil || len(routes) == 0 {
		return blocked
	}
	return nil
}

func edgeLock(dir string) (*os.File, error) {
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, blocked
	}
	lock, e := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		lock.Close()
		return nil, e
	}
	return lock, nil
}

var (
	interfaceName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
	serviceName   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*[.]service$`)
)

// valid checks the configuration for the host that runs on arch.
func (c edgeConfig) valid(arch string) bool {
	host, ok := standalone(c.Image)
	if !ok || !nodeName.MatchString(c.Name) || c.Model != "generic" || c.Architecture != arch || arch != host.arch {
		return false
	}
	if host.variant == edgeHost.variant {
		return interfaceName.MatchString(c.WireguardInterface) && serviceName.MatchString(c.IngressService)
	}
	return c.WireguardInterface == "" && c.IngressService == ""
}

// EdgeUpdate owns only the journal of a host outside the cluster and never calls Kubernetes.
func EdgeUpdate(ctx context.Context) error {
	var c edgeConfig
	if runtime.GOOS != "linux" || os.Geteuid() != 0 ||
		!strings.Contains("\n"+readValue("/etc/kairos-release")+"\n", "\nKAIROS_MODEL=\"generic\"\n") {
		return blocked
	}
	if json.Unmarshal([]byte(readValue("/etc/platform-edge-update.json")), &c) != nil || !c.valid(runtime.GOARCH) || c.Name != readValue("/etc/platform-host") {
		return blocked
	}
	run := func(tool string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, tool, args...).Output()
	}
	for _, p := range []string{"/run/cos/live_mode", "/run/cos/recovery_mode", "/usr/bin/k3s"} {
		if _, e := os.Lstat(p); !os.IsNotExist(e) {
			return blocked
		}
	}
	for _, p := range []string{"/usr/local", "/run/initramfs/cos-state"} {
		if _, e := run("mountpoint", "-q", p); e != nil {
			return blocked
		}
	}
	if e := os.MkdirAll(stateDir, 0700); e != nil {
		return e
	}
	lock, e := edgeLock(stateDir)
	if e != nil {
		return e
	}
	defer lock.Close()
	host, _ := standalone(c.Image)
	path := filepath.Join(stateDir, "edge.json")
	if e = c.healthy(run); e != nil {
		return e
	}
	j, e := Load(path)
	if e != nil || !host.owns(j.Installed.Image) {
		return blocked
	}
	if j.Pending != nil {
		boot, e := observeSlot()
		if e != nil {
			return e
		}
		boot.ServiceReady = true
		next, e := j.Confirm("edge", boot)
		if e != nil {
			return e
		}
		return next.Save(path)
	}
	if !c.inWindow(time.Now()) {
		return nil
	}
	target, e := discoverProfile(ctx, "kairos-edge.yml", host.repo(), c.verify, 1)
	if e != nil {
		return e
	}
	if target.Sequence <= j.Installed.Sequence || target.Image == j.Installed.Image {
		return nil
	}
	step := transition{
		observe: observeSlot,
		eligible: func(Release) error {
			if !c.inWindow(time.Now()) {
				return blocked
			}
			return c.healthy(run)
		},
		save: func(next Journal) error { return next.Save(path) },
		dryRun: func(ctx context.Context, ref string) error {
			return exec.CommandContext(ctx, "kairos-agent", "upgrade", "--dry-run", "--source", "oci:"+ref).Run()
		},
		stage: func(ctx context.Context, ref string) error {
			return exec.CommandContext(ctx, "kairos-agent", "upgrade", "--source", "oci:"+ref).Run()
		},
		reboot: func() error { _, err := run("systemctl", "reboot", "--no-block"); return err },
	}
	return step.prepare(ctx, j, target)
}
