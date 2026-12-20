package hostupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const stateDir = "/usr/local/var/lib/platform-update"
const slot = "/run/initramfs/cos-state/cOS/active.img"

func readValue(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func observeSlot() (Boot, error) {
	var boot Boot
	boot.ID = readValue("/proc/sys/kernel/random/boot_id")
	boot.Active = strings.Contains(" "+readValue("/proc/cmdline")+" ", " root=LABEL=COS_ACTIVE ")
	if !boot.Active || !bootID.MatchString(boot.ID) {
		return boot, blocked
	}
	f, err := os.Open(slot)
	if err != nil {
		return boot, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil || n == 0 {
		return boot, blocked
	}
	boot.SlotHash = hex.EncodeToString(h.Sum(nil))
	return boot, nil
}

func healthyServer(ctx context.Context, id string) error {
	if err := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "k3s.service").Run(); err != nil {
		return blocked
	}
	query := func(args ...string) (string, error) {
		data, err := exec.CommandContext(ctx, "k3s", append([]string{"kubectl", "--request-timeout=10s", "get"}, args...)...).Output()
		return strings.TrimSpace(string(data)), err
	}
	ready, err := query("--raw=/readyz")
	if err != nil || ready != "ok" {
		return blocked
	}
	node := readValue("/etc/platform-host")
	if node == "" || strings.HasPrefix(node, "-") {
		return blocked
	}
	status, err := query("node", node, "-o", `jsonpath={.status.nodeInfo.bootID}/{.status.conditions[?(@.type=="Ready")].status}`)
	if err != nil || status != id+"/True" {
		return blocked
	}
	return nil
}

// A successful external restore drill is recorded by the operator on the
// server. It names both the installed release and the exact proposed target.
type restoreProof struct {
	Installed, Target, ArchiveSHA256 string
	Snapshot, Verified               time.Time
}

func (p restoreProof) permits(now time.Time, installed, target string) bool {
	return p.Installed == installed && p.Target == target && hash.MatchString(p.ArchiveSHA256) && !p.Snapshot.After(p.Verified) && !p.Verified.After(now) && now.Sub(p.Snapshot) <= 24*time.Hour
}

func (t Topology) eligibleServer(now time.Time, installed, target string, setup bool) error {
	if !t.Updates.Window.Contains(now, true) {
		return errors.New("outside control plane maintenance hour")
	}
	if setup {
		return nil
	}
	var proof restoreProof
	if json.Unmarshal([]byte(readValue(stateDir+"/restore.json")), &proof) != nil || !proof.permits(now, installed, target) {
		return errors.New("a fresh restore record for this exact transition is required")
	}
	return nil
}

// ServerUpdate retains the original command name for existing server units.
func ServerUpdate(ctx context.Context, mode, baseline string) error {
	var t Topology
	if json.Unmarshal([]byte(readValue("/etc/platform-update.json")), &t) != nil || !t.valid() || t.Name != readValue("/etc/platform-host") {
		return blocked
	}
	if runtime.GOOS != "linux" || (runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64") || os.Geteuid() != 0 || !strings.Contains("\n"+readValue("/etc/kairos-release")+"\n", "\nKAIROS_MODEL=\""+t.Model+"\"\n") {
		return blocked
	}
	for _, p := range []string{"/run/cos/live_mode", "/run/cos/recovery_mode", "/var/lib/incus"} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			return blocked
		}
	}
	for _, p := range []string{"/usr/local", "/var/lib/rancher", "/run/initramfs/cos-state"} {
		if err := exec.CommandContext(ctx, "mountpoint", "-q", p).Run(); err != nil {
			return blocked
		}
	}
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(stateDir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return blocked
	}
	lock, err := os.OpenFile(stateDir+"/lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	path := filepath.Join(stateDir, "state.json")
	if mode == "initialize" {
		if _, err = os.Lstat(path); !os.IsNotExist(err) || !matchesModel(baseline, t.Model) {
			return blocked
		}
		current, err := Verify(ctx, baseline)
		if err != nil {
			return err
		}
		boot, err := observeSlot()
		if err != nil {
			return err
		}
		if err = t.healthy(ctx, boot.ID); err != nil {
			return err
		}
		return (Journal{Installed: current, SlotHash: boot.SlotHash}).Save(path)
	}
	j, err := Load(path)
	if err != nil {
		return err
	}
	if !matchesModel(j.Installed.Image, t.Model) {
		return blocked
	}
	if mode == "tick" {
		if j.Pending != nil {
			mode = "confirm"
		} else {
			if !t.Updates.Enabled {
				return nil
			}
			local, e := t.node(ctx, t.Name)
			if e != nil {
				return e
			}
			if !local.confirmed(j.Installed) {
				mode = "confirm"
			} else {
				mode = t.scheduledMode(time.Now(), local)
				if mode == "" {
					return nil
				}
			}
		}
	}
	if mode == "confirm" {
		boot, err := observeSlot()
		if err != nil {
			return err
		}
		if err = t.healthy(ctx, boot.ID); err != nil {
			return err
		}
		if j.Pending != nil {
			node, e := t.node(ctx, t.Name)
			expected := readValue("/usr/lib/platform-update/k3s-version")
			if e != nil || !k3sVersion.MatchString(expected) || node.Status.NodeInfo.KubeletVersion != expected {
				return blocked
			}
			if t.Role == "server" && t.network(ctx) != nil {
				return blocked
			}
			boot.NodeReady, boot.ServiceReady, boot.APIReady = true, true, true
			done, err := j.Confirm(t.Role, boot)
			if err != nil {
				return err
			}
			if err = done.Save(path); err != nil {
				return err
			}
			j = done
		}
		if !boot.Active || boot.SlotHash != j.SlotHash {
			return blocked
		}
		return t.publish(ctx, j.Installed)
	}
	if j.Pending != nil {
		return blocked
	}
	if !t.Updates.Enabled {
		return nil
	}
	if mode == "coordinate" && t.Role != "server" || mode == "request" && t.Role != "agent" {
		return nil
	}
	if mode != "coordinate" && mode != "request" && mode != "apply" {
		return blocked
	}
	if mode == "apply" && (t.Role == "server" && !t.Updates.Window.Contains(time.Now(), true) || t.Role == "agent" && !t.Updates.Window.Contains(time.Now(), false)) {
		return nil
	}
	if err = t.healthy(ctx, readValue("/proc/sys/kernel/random/boot_id")); err != nil {
		return err
	}
	targets, err := pair(ctx)
	if err != nil {
		return err
	}
	target := targets[t.Model]
	if mode == "coordinate" {
		return t.coordinate(ctx, j.Installed, targets)
	}
	if target.Sequence <= j.Installed.Sequence || target.Image == j.Installed.Image {
		return nil
	}
	version, e := targetVersion(ctx, target, t.KairosMinor)
	local, e2 := t.node(ctx, t.Name)
	if e != nil || e2 != nil || !strings.HasPrefix(version, "v"+t.Minor+".") || !allowedVersion(local.Status.NodeInfo.KubeletVersion, version) {
		return blocked
	}
	if t.Role == "server" {
		if local.Metadata.Annotations[prefix+"permit"] != "" || t.network(ctx) != nil {
			return blocked
		}
		for id := range t.Workers {
			w, e := t.node(ctx, id)
			if e != nil || !w.ready() || w.Spec.Unschedulable || !allowedVersion(w.Status.NodeInfo.KubeletVersion, version) {
				return blocked
			}
		}
	}
	if mode == "request" {
		if !t.Updates.Window.Contains(time.Now(), false) {
			return blocked
		}
		return t.request(ctx, targets[t.ServerModel], target)
	}
	fmt.Printf("Verified %s approval=%d\n", target.Image, target.Sequence)
	step := transition{
		observe: observeSlot,
		eligible: func(r Release) error {
			if t.Role == "agent" {
				if err := t.workerGate(ctx, targets[t.ServerModel], r); err != nil {
					return err
				}
			} else if err := t.eligibleServer(time.Now(), j.Installed.Image, r.Image, t.SetupWithoutRestore); err != nil {
				return err
			}
			return t.healthy(ctx, readValue("/proc/sys/kernel/random/boot_id"))
		},
		save: func(next Journal) error { return next.Save(path) },
		dryRun: func(ctx context.Context, ref string) error {
			return exec.CommandContext(ctx, "kairos-agent", "upgrade", "--dry-run", "--source", "oci:"+ref).Run()
		},
		stage: func(ctx context.Context, ref string) error {
			return exec.CommandContext(ctx, "kairos-agent", "upgrade", "--source", "oci:"+ref).Run()
		},
		reboot: func() error { return exec.CommandContext(ctx, "systemctl", "reboot", "--no-block").Run() },
	}
	return step.prepare(ctx, j, target)
}

// RestoreRecord validates operator evidence before transfer. The host checks
// the same transition again immediately before staging and reboot.
func RestoreRecord(data []byte, now time.Time, installed string) ([]byte, error) {
	var p restoreProof
	if json.Unmarshal(data, &p) != nil || !image.MatchString(installed) || !image.MatchString(p.Target) ||
		strings.Contains(installed, "-rpi4@") != strings.Contains(p.Target, "-rpi4@") ||
		installed == p.Target || !p.permits(now, installed, p.Target) {
		return nil, blocked
	}
	return json.Marshal(p)
}

// scheduledMode runs under the journal lock. Keep settling outstanding
// permits even when the window for starting new work has closed.
func (t Topology) scheduledMode(now time.Time, local nodeInfo) string {
	if t.Role == "server" {
		if local.Metadata.Annotations[prefix+"permit"] != "" || t.Updates.Window.Contains(now, false) {
			return "coordinate"
		}
		if t.Updates.Window.Contains(now, true) {
			return "apply"
		}
	} else if t.Updates.Window.Contains(now, false) {
		if local.Spec.Unschedulable {
			if local.Metadata.Labels[ownerKey] == local.Status.NodeInfo.BootID && local.Status.NodeInfo.BootID != "" {
				return "apply"
			}
			return ""
		}
		return "request"
	}
	return ""
}
