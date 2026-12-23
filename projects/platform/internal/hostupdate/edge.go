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

const edgePin = "4a76a86b50c6473b9b832408f3effe7bd3a75c9a"
const edgeRepo = "ghcr.io/sphr2k/platform/kairos-edge"

var edgeImage = regexp.MustCompile("^" + regexp.QuoteMeta(edgeRepo) + "@sha256:[0-9a-f]{64}$")

type edgeConfig struct {
	Name, Model, Architecture, Image, KairosMinor, Timezone, Window, WireguardInterface, IngressService string
	Enabled                                                                                             bool
}

func (c edgeConfig) inWindow(now time.Time) bool {
	w := inventory.Window{Timezone: c.Timezone, Worker: c.Window}
	return c.Enabled && w.Contains(now, false)
}

func edgeIndex(raw []byte) bool {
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
		if found || m.Platform.OS != "linux" || m.Platform.Architecture != "amd64" || !edgeImage.MatchString(edgeRepo+"@"+m.Digest) {
			return false
		}
		found = true
	}
	return found
}

func (j Journal) validEdge() bool {
	if !hash.MatchString(j.SlotHash) || j.Installed.Sequence == 0 {
		return false
	}
	p := j.Pending
	return p == nil || edgeImage.MatchString(p.Target.Image) && p.Target.Sequence > j.Installed.Sequence && p.Target.Image != j.Installed.Image && bootID.MatchString(p.BootID) && (p.SlotHash == "" || hash.MatchString(p.SlotHash) && p.SlotHash != j.SlotHash)
}

func (c edgeConfig) verify(ctx context.Context, ref string) (Release, error) {
	if !edgeImage.MatchString(ref) {
		return Release{}, blocked
	}
	r, e := verifyProfile(ctx, ref, true)
	if e != nil {
		return Release{}, e
	}
	if _, e = sourceDockerfile(ctx, r, c.KairosMinor, "edge/Dockerfile"); e != nil {
		return Release{}, e
	}
	return r, nil
}

func (c edgeConfig) healthy(run runner) error {
	for _, unit := range []string{"ssh.service", c.IngressService} {
		if _, e := run("systemctl", "is-active", "--quiet", unit); e != nil {
			return blocked
		}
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

// EdgeUpdate owns only the standalone edge journal and never calls Kubernetes.
func EdgeUpdate(ctx context.Context) error {
	var c edgeConfig
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 ||
		!strings.Contains("\n"+readValue("/etc/kairos-release")+"\n", "\nKAIROS_MODEL=\"generic\"\n") {
		return blocked
	}
	if json.Unmarshal([]byte(readValue("/etc/platform-edge-update.json")), &c) != nil || !nodeName.MatchString(c.Name) || c.Name != readValue("/etc/platform-host") || c.Model != "generic" || c.Architecture != "amd64" || !edgeImage.MatchString(c.Image) ||
		!regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`).MatchString(c.WireguardInterface) || !regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*[.]service$`).MatchString(c.IngressService) {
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
	path := filepath.Join(stateDir, "edge.json")
	if e = c.healthy(run); e != nil {
		return e
	}
	j, e := Load(path)
	if e != nil || !edgeImage.MatchString(j.Installed.Image) {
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
	target, e := discoverProfile(ctx, "kairos-edge.yml", edgeRepo, c.verify)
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
