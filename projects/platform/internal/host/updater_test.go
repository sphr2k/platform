package host

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBootstrapUpdaterRejectsInvalidInput(t *testing.T) {
	digest := strings.Repeat("a", 64)
	node := Node{Model: "rpi4", Role: "server", Architecture: "arm64", Image: piImage + digest}
	never := func(string, []byte) (string, error) { t.Fatal("unexpected remote operation"); return "", nil }
	for _, slot := range []string{"", digest + ";id", strings.Repeat("g", 64)} {
		if bootstrapUpdater(never, "pi", node, "tools", slot) == nil {
			t.Fatal("accepted invalid slot")
		}
	}
	for _, change := range []func(*Node){func(n *Node) { n.Role = "unknown" }, func(n *Node) { n.Model = "generic" }, func(n *Node) { n.Image = piImage + digest + ";id" }} {
		other := node
		change(&other)
		if bootstrapUpdater(never, "pi", other, "tools", digest) == nil {
			t.Fatal("accepted invalid host")
		}
	}
	calls := 0
	mismatch := errors.New("slot mismatch")
	run := func(command string, b []byte) (string, error) {
		calls++
		if !strings.Contains(command, digest) || len(b) != 0 || strings.Contains(command, "mkdir") {
			t.Fatal("unexpected mutation before slot verification")
		}
		return "", mismatch
	}
	if !errors.Is(bootstrapUpdater(run, "pi", node, "tools", digest), mismatch) || calls != 1 {
		t.Fatal("ignored slot mismatch")
	}
}

func TestBootstrapUpdaterMissingTool(t *testing.T) {
	digest := strings.Repeat("b", 64)
	node := Node{Model: "rpi4", Role: "server", Architecture: "arm64", Image: piImage + digest}
	var commands []string
	run := func(command string, b []byte) (string, error) {
		commands = append(commands, command)
		if len(b) > 0 || strings.Contains(command, "server-update initialize") {
			t.Fatal("unverified tool reached host")
		}
		return "", nil
	}
	if installBootstrapTools(run, "pi", node, t.TempDir(), digest, map[string]string{"gh": digest, "oras": digest, "platformctl": digest}) == nil || len(commands) != 3 || !strings.Contains(commands[2], "rmdir -- /run/platform-updater") {
		t.Fatal("expected failure and cleanup")
	}
}

func TestRecordRestore(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	hash := strings.Repeat("a", 64)
	node := Node{Model: "rpi4", Role: "server", Architecture: "arm64", Image: piImage + hash}
	evidence := []byte(fmt.Sprintf(`{"Installed":%q,"Target":%q,"ArchiveSHA256":%q,"Snapshot":%q,"Verified":%q}`, node.Image, piImage+strings.Repeat("b", 64), hash, now.Format(time.RFC3339), now.Format(time.RFC3339)))
	calls := 0
	pending := "null"
	run := func(command string, b []byte) (string, error) {
		calls++
		if strings.Contains(command, "'") {
			t.Fatal("unsafe shell quoting")
		}
		if b == nil {
			return fmt.Sprintf(`{"Installed":{"Image":%q,"Sequence":1},"SlotHash":%q,"Pending":%s}`, node.Image, hash, pending), nil
		}
		if strings.Contains(command, "--on-calendar=") || !strings.Contains(command, "platform-first-update.timer") || !strings.Contains(command, "flock -n") || !strings.Contains(command, "mv -fT") || string(b) != string(evidence) {
			t.Fatal("invalid timer or receipt")
		}
		return "", nil
	}
	if recordRestore(run, "pi", node, evidence, now.Add(25*time.Hour)) == nil || calls != 0 {
		t.Fatal("accepted stale proof")
	}
	pending = "{}"
	if recordRestore(run, "pi", node, evidence, now) == nil || calls != 1 {
		t.Fatal("pending transition")
	}
	pending = "null"
	if err := recordRestore(run, "pi", node, evidence, now); err != nil || calls != 3 {
		t.Fatal(err, calls)
	}
}

func TestWorkerBootstrapTick(t *testing.T) {
	digest := strings.Repeat("c", 64)
	node := Node{Model: "generic", Role: "agent", Architecture: "amd64", Image: genericImage + digest}
	if !bootstrapTarget("edge-worker", node) {
		t.Fatal("valid worker rejected")
	}
	other := node
	other.Image = piImage + digest
	if bootstrapTarget("edge-worker", other) {
		t.Fatal("mismatched model accepted")
	}
	dir := t.TempDir()
	pins := map[string]string{}
	for _, name := range []string{"gh", "oras", "platformctl"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
		pins[name] = fmt.Sprintf("%x", sha256.Sum256([]byte(name)))
	}
	var cmds []string
	run := func(command string, b []byte) (string, error) {
		cmds = append(cmds, command)
		return "", nil
	}
	if err := installBootstrapTools(run, "edge-worker", node, dir, digest, nil); err == nil || len(cmds) != 1 {
		t.Fatal("missing pins allowed mutation")
	}
	cmds = nil
	if err := installBootstrapTools(run, "edge-worker", node, dir, digest, pins); err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 7 || !strings.Contains(cmds[5], "initialize "+node.Image) || !strings.Contains(cmds[6], "server-update tick") || !strings.Contains(cmds[6], "--on-calendar=") {
		t.Fatal(cmds)
	}
}
