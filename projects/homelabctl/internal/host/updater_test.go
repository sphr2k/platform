package host

import (
	"errors"
	"strings"
	"testing"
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
	for _, change := range []func(*Node){func(n *Node) { n.Role = "agent" }, func(n *Node) { n.Model = "generic" }, func(n *Node) { n.Image = piImage + digest + ";id" }} {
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
	if bootstrapUpdater(run, "pi", node, t.TempDir(), digest) == nil || len(commands) != 3 || !strings.Contains(commands[2], "rmdir -- /run/platform-updater") {
		t.Fatal("expected failure and cleanup")
	}
}
