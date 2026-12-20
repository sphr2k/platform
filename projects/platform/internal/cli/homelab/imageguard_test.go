package homelab

import (
	"strings"
	"testing"
)

func TestRetiredImageGuardOnlyNeverAccessesHostOrCluster(t *testing.T) {
	for _, verb := range []string{"plan", "apply"} {
		code, _, stderr := runArgs(t, verb, "node", "node-3", "--imageguard-only", "--platform-file", "/nonexistent/platform.yaml")
		if code == 0 || !strings.Contains(stderr, "host-service") || strings.Contains(stderr, "open platform") {
			t.Fatalf("retired invocation did not fail before access: %d %s", code, stderr)
		}
	}
}
