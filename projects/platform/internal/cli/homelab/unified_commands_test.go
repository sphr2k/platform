package homelab

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/sphr2k/charmcli"
)

func TestUnifiedCommandSurface(t *testing.T) {
	for _, args := range [][]string{
		{"get", "gitops", "--help"},
		{"describe", "gitops", "--help"},
		{"plan", "cluster", "--help"},
		{"plan", "node", "--help"},
		{"plan", "gitops", "--help"},
		{"plan", "app-dependencies", "--help"},
		{"plan", "platform-components", "--help"},
		{"apply", "gitops", "--help"},
		{"apply", "app-dependencies", "--help"},
		{"apply", "platform-components", "--help"},
	} {
		code, stdout, stderr := runArgs(t, args...)
		if code != 0 || !strings.Contains(strings.ToLower(stdout), "usage") {
			t.Fatalf("%s: exit=%d stdout=%q stderr=%q", strings.Join(args, " "), code, stdout, stderr)
		}
	}
}

func TestLegacyNamespacesAreHiddenAndDeprecated(t *testing.T) {
	var out bytes.Buffer
	runtime := &charmcli.Runtime{Streams: charmcli.Streams{In: strings.NewReader(""), Out: &out, Err: io.Discard}}
	root := newRootCommand(runtime)
	for _, path := range [][]string{{"gitops"}, {"update"}, {"update", "apps"}, {"update", "platform-components"}} {
		cmd, _, err := root.Find(path)
		if err != nil {
			t.Fatalf("find %v: %v", path, err)
		}
		if !cmd.Hidden || cmd.Deprecated == "" {
			t.Fatalf("%v must be hidden/deprecated: hidden=%t deprecated=%q", path, cmd.Hidden, cmd.Deprecated)
		}
	}
	nodeApply, _, err := root.Find([]string{"apply", "node"})
	if err != nil {
		t.Fatal(err)
	}
	if flag := nodeApply.Flags().Lookup("dry-run"); flag == nil || flag.Deprecated == "" {
		t.Fatalf("apply node --dry-run must be deprecated: %#v", flag)
	}
}

func TestGetGitOpsDoesNotRequireClusterAccess(t *testing.T) {
	code, stdout, stderr := runArgs(t, "get", "gitops", "--repo-root", t.TempDir())
	if code != 0 || !strings.Contains(stdout, "GitOps") {
		t.Fatalf("get gitops: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}
