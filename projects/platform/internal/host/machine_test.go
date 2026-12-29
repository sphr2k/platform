package host

import (
	"bytes"
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The shell on the host decides whether a file keeps its secret.
func TestContainsSecret(t *testing.T) {
	run := func(ctx context.Context, command string, stdin []byte) (string, error) {
		shell := exec.CommandContext(ctx, "/bin/sh", "-eu", "-c", command)
		shell.Stdin = bytes.NewReader(stdin)
		out, err := shell.Output()
		return strings.TrimSpace(string(out)), err
	}
	directory := t.TempDir()
	write(t, directory, "file", "before\nfirst*\n[second]\nafter\n")
	path := filepath.Join(directory, "file")
	for value, want := range map[string]bool{"first*\n[second]\n": true, "[second]": true, "*": true, "before*after": false, "[a-z]": false, "other": false} {
		if got, err := containsSecret(t.Context(), run, path, value); err != nil || got != want {
			t.Errorf("%q: %v, %v", value, got, err)
		}
	}
}
