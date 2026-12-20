package hostupdate

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/sphr2k/platform/projects/homelabctl/internal/inventory"
)

const edgePin = "4a76a86b50c6473b9b832408f3effe7bd3a75c9a"
const edgeRepo = "ghcr.io/sphr2k/platform/kairos-edge"
const legacyEdgeRepo = "ghcr.io/sphr2k/incus-ops/kairos-ingress"
const oldDir = "/var/lib/kairos/upgrade"
const edgeTimer = "platform-edge-update.timer"
const oldTimer = "kairos-upgrade.timer"

var edgeImage = regexp.MustCompile("^" + regexp.QuoteMeta(edgeRepo) + "@sha256:[0-9a-f]{64}$")
var legacyEdgeImage = regexp.MustCompile("^" + regexp.QuoteMeta(legacyEdgeRepo) + "@sha256:[0-9a-f]{64}$")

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
	if !hash.MatchString(j.SlotHash) || (j.Installed.Sequence == 0) != legacyEdgeImage.MatchString(j.Installed.Image) {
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

// The old updater recorded a verified digest and slot under its own sequence.
// The first edge approval starts an independent monotonic sequence.
func legacyBaseline(raw []byte, boot Boot) (Journal, error) {
	var old struct {
		Installed struct {
			Digest, SlotHash string
			Sequence         uint64
		}
		Pending json.RawMessage
	}
	if json.Unmarshal(raw, &old) != nil || string(old.Pending) != "null" || !boot.Active || old.Installed.Sequence == 0 || old.Installed.SlotHash != boot.SlotHash {
		return Journal{}, blocked
	}
	j := Journal{Installed: Release{Image: legacyEdgeRepo + "@" + old.Installed.Digest}, SlotHash: boot.SlotHash}
	if !legacyEdgeImage.MatchString(j.Installed.Image) || !j.valid() {
		return Journal{}, blocked
	}
	return j, nil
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

func timerOff(run runner) bool {
	state := func(field string) string {
		b, err := run("systemctl", "show", "--value", "-p", field, oldTimer)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	return state("ActiveState") == "inactive" && (state("UnitFileState") == "disabled" || state("LoadState") == "not-found")
}

func transferTimer(run runner) error {
	restore := func(cause error) error {
		_, err := run("systemctl", "enable", "--now", oldTimer, "kairos-upgrade-boot-check.service")
		return errors.Join(cause, err)
	}
	if _, err := run("systemctl", "disable", "--now", oldTimer, "kairos-upgrade-boot-check.service"); err != nil {
		return restore(err)
	}
	if !timerOff(run) {
		return restore(blocked)
	}
	if _, err := run("systemctl", "enable", "--now", edgeTimer); err != nil {
		if _, stop := run("systemctl", "disable", "--now", edgeTimer); stop != nil {
			return errors.Join(err, stop)
		}
		return restore(err)
	}
	return nil
}

func (c edgeConfig) handoff(ctx context.Context, run runner, path string) error {
	if _, e := time.LoadLocation(c.Timezone); e != nil || c.Timezone == "" {
		return blocked
	}
	if _, e := time.Parse("15:04", c.Window); e != nil {
		return blocked
	}
	if _, e := c.verify(ctx, c.Image); e != nil {
		return e
	}
	if _, e := run("systemctl", "cat", edgeTimer, "platform-edge-update.service"); e != nil {
		return e
	}
	old, e := edgeLock(oldDir)
	if e != nil {
		return e
	}
	defer old.Close()
	host, e := os.Hostname()
	if e != nil || readValue("/etc/sysconfig/kairos-upgrade") != "KAIROS_UPGRADE_PROFILE=ingress\nKAIROS_UPGRADE_HOST="+host {
		return blocked
	}
	info, e := os.Lstat(oldDir + "/state.json")
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return blocked
	}
	b, e := observeSlot()
	if e != nil {
		return e
	}
	j, e := legacyBaseline([]byte(readValue(oldDir+"/state.json")), b)
	if e != nil {
		return e
	}
	if _, e = os.Lstat(path); os.IsNotExist(e) {
		if e = j.Save(path); e != nil {
			return e
		}
	} else if current, e := Load(path); e != nil || current != j {
		return blocked
	}
	return transferTimer(run)
}

// EdgeUpdate owns only the standalone edge journal and never calls Kubernetes.
func EdgeUpdate(ctx context.Context, mode string) error {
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
	if mode == "handoff" && c.Enabled {
		return c.handoff(ctx, run, path)
	}
	if mode != "scheduled" || !timerOff(run) {
		return blocked
	}
	j, e := Load(path)
	if e != nil || !(edgeImage.MatchString(j.Installed.Image) || legacyEdgeImage.MatchString(j.Installed.Image)) {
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
	var target Release
	if legacyEdgeImage.MatchString(j.Installed.Image) {
		// The first transition must use exactly the replacement approved for handoff.
		target, e = c.verify(ctx, c.Image)
	} else {
		target, e = discoverProfile(ctx, "kairos-edge.yml", edgeRepo, c.verify)
	}
	if e != nil {
		return e
	}
	if target.Sequence <= j.Installed.Sequence || target.Image == j.Installed.Image {
		return nil
	}
	step := transition{
		observe: observeSlot,
		eligible: func(Release) error {
			if !c.inWindow(time.Now()) || !timerOff(run) {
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
