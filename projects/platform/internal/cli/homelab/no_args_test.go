package homelab

import (
	"os"
	"strings"
	"testing"
)

func TestExplicitEmptyInvocationDoesNotReadTestRunnerFlags(t *testing.T) {
	original := os.Args
	os.Args = []string{"platformctl.test", "--test.timeout=10m"}
	t.Cleanup(func() { os.Args = original })
	code, stdout, stderr := runArgs(t)
	if code != 0 || !strings.Contains(strings.ToLower(stdout), "usage") {
		t.Fatalf("empty invocation exit=%d stderr=%q", code, stderr)
	}
}
