package homelab

import (
	"strings"
	"testing"
)

const (
	crioApplyCommand = "apply"
	crioPlanCommand  = "plan"
)

func TestCRIOPackageOperationsRequireExplicitNode(t *testing.T) {
	for _, verb := range []string{crioPlanCommand, crioApplyCommand} {
		code, _, stderr := runArgs(t, verb, "node", "--crio-only")
		if code == 0 || !strings.Contains(strings.ToLower(stderr), "--crio-only requires an explicit node name") {
			t.Fatalf("%s: exit=%d stderr=%s", verb, code, stderr)
		}
		code, _, stderr = runArgs(t, verb, "node", "example", "--crio-only", "--enroll")
		if code == 0 || !strings.Contains(strings.ToLower(stderr), "cannot be combined") {
			t.Fatalf("%s: exit=%d stderr=%s", verb, code, stderr)
		}
	}
}
