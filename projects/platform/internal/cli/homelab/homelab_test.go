package homelab

import (
	"strings"
	"testing"
)

func TestHomelabSurface(t *testing.T) {
	domain := newHomelabCommand(&commandState{})
	for _, path := range []string{"get nodes", "describe node", "describe cluster", "describe operator", "describe updates", "describe imageguard", "prepare media", "plan node", "apply node", "plan cluster", "apply cluster", "plan gitops", "apply gitops", "kubeconfig"} {
		cmd, args, err := domain.Find(strings.Fields(path))
		if err != nil || len(args) != 0 || cmd.RunE == nil {
			t.Fatalf("missing command %s", path)
		}
		if path == "plan cluster" && (cmd.Flags().Lookup("apply") != nil || cmd.Flags().Lookup("recover-credential") != nil) {
			t.Fatal("plan exposes writes")
		}
		if path == "apply cluster" && cmd.Flags().Lookup("recover-credential") == nil {
			t.Fatal("missing explicit recovery")
		}
	}
}
