package host

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestOEMRestartFollowsServiceInvocation(t *testing.T) {
	var i Inventory
	i.Hosts.Nodes = map[string]Node{"worker": {Role: "agent", Architecture: "amd64"}}
	stage := file{"90-k3s.yaml", []byte("stage")}
	digest := fmt.Sprintf("%x  /oem/90-k3s.yaml", sha256.Sum256(stage.data))
	invocation, pending, current := "first", "", "absent"
	writes := 0
	run := func(command string, input []byte) (string, error) {
		if strings.Contains(command, "systemctl restart") || strings.Contains(command, "reboot") {
			t.Fatal("unexpected disruption")
		}
		switch {
		case strings.Contains(command, "InvocationID"):
			return invocation + "\n" + pending, nil
		case strings.Contains(command, "sha256sum"):
			return current, nil
		case strings.Contains(command, "cat >/run/platformctl-k3s-restart"):
			pending = string(input)
			writes++
		case strings.Contains(command, "run-stage"):
			current = digest
			writes++
		}
		return "", nil
	}
	check := func(op, state string, restart bool, wantWrites int) {
		t.Helper()
		var out bytes.Buffer
		if err := i.reconcile(t.Context(), "worker", op, []file{stage}, run, nil, &out); err != nil {
			t.Fatal(err)
		}
		if writes != wantWrites || !strings.Contains(out.String(), state+" /oem/90-k3s.yaml") || strings.Contains(out.String(), "restart required k3s-agent.service") != restart {
			t.Fatalf("%s: writes=%d, output=%s", op, writes, out.String())
		}
	}
	check("diff", "missing", true, 0)
	current = "old digest"
	check("apply", "drifted", true, 2)
	check("diff", "unchanged", true, 2)
	invocation = "second"
	check("apply", "unchanged", false, 2)
}
