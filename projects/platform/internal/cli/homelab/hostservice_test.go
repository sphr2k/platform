package homelab

import (
	"strings"
	"testing"
)

func TestHostServiceRequiresExplicitTargetAndOperationBeforeHostAccess(t *testing.T) {
	for _, verb := range []string{"plan", "apply"} {
		for _, args := range [][]string{
			{verb, "host-service"},
			{verb, "host-service", "node-3"},
			{verb, "host-service", "node-3", "--product=imageguard", "--action=recover"},
		} {
			code, _, stderr := runArgs(t, args...)
			if code == 0 || strings.Contains(stderr, "dial") || strings.Contains(stderr, "kubeconfig") {
				t.Fatalf("invalid invocation reached external access: %d %s", code, stderr)
			}
		}
	}
}
