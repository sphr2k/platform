package host

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestBootstrapUpdaterRejectsInvalidInput(t *testing.T) {
	digest := strings.Repeat("a", 64)
	node := Node{Model: "rpi4", Role: "server", Architecture: "arm64", Image: piImage + digest}
	never := func(string, []byte) (string, error) { t.Fatal("unexpected remote operation"); return "", nil }
	for _, slot := range []string{"", digest + ";id", strings.Repeat("g", 64)} {
		if bootstrapUpdater(never, "pi", node, slot) == nil {
			t.Fatal("accepted invalid slot")
		}
	}
	for _, change := range []func(*Node){func(n *Node) { n.Role = "unknown" }, func(n *Node) { n.Model = "generic" }, func(n *Node) { n.Image = piImage + digest + ";id" }} {
		other := node
		change(&other)
		if bootstrapUpdater(never, "pi", other, digest) == nil {
			t.Fatal("accepted invalid host")
		}
	}
}

func TestBootstrapUpdater(t *testing.T) {
	image, slot := strings.Repeat("a", 64), strings.Repeat("b", 64)
	node := Node{Model: "rpi4", Role: "server", Architecture: "arm64", Image: piImage + image}
	failed := errors.New("slot mismatch")
	calls := 0
	run := func(command string, b []byte) (string, error) {
		calls++
		// The remote shell runs with -e, so each check guards the last line.
		checks, start, ok := strings.Cut(command, "\n/usr/lib/platform-agent server-update initialize ")
		if !ok || start != node.Image || len(b) != 0 || strings.Contains(command, "'") ||
			!strings.Contains(checks, "test ! -e /usr/local/var/lib/platform-update/state.json") || !strings.Contains(checks, `= "`+slot+`"`) {
			t.Fatal(command)
		}
		return "", failed
	}
	if !errors.Is(bootstrapUpdater(run, "pi", node, slot), failed) || calls != 1 {
		t.Fatal("ignored failed initialization")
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
		if !strings.Contains(command, "systemctl is-active --quiet platform-server-update.timer") || !strings.Contains(command, "flock -n") || !strings.Contains(command, "mv -fT") || string(b) != string(evidence) {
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

func TestBootstrapTarget(t *testing.T) {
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
}
