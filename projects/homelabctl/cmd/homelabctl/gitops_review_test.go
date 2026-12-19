package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	gitopsdomain "github.com/sphr2k/platform/projects/homelabctl/internal/gitops"
)

func TestReviewPreparedGitOpsStagesBeforeOpeningTemporaryWorkspace(t *testing.T) {
	checkout := filepath.Join(t.TempDir(), "checkout")
	if err := os.Mkdir(checkout, 0o755); err != nil {
		t.Fatal(err)
	}
	runReviewGit(t, checkout, "init")
	runReviewGit(t, checkout, "config", "user.name", "Test")
	runReviewGit(t, checkout, "config", "user.email", "test@example.invalid")
	if err := os.WriteFile(filepath.Join(checkout, "README.md"), []byte("baseline\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runReviewGit(t, checkout, "add", "README.md")
	runReviewGit(t, checkout, "commit", "-m", "baseline")
	prepared, err := (gitopsdomain.Operation{
		RepoRoot: checkout, GitOpsCheckout: checkout, Renderer: reviewRenderer{},
		Target: "test", GitOpsRepo: "https://example.invalid/gitops.git", KubernetesVersion: "1.34.3",
	}).Prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	workspace := prepared.Workspace()

	opened := false
	err = reviewPreparedGitOps(context.Background(), prepared, func() (bool, error) { return true, nil }, func(path string) error {
		opened = true
		if path != prepared.Workspace() {
			t.Fatalf("opened workspace = %q, want %q", path, prepared.Workspace())
		}
		staged, err := runReviewGit(t, prepared.Workspace(), "diff", "--cached", "--name-only")
		if err != nil {
			return err
		}
		if strings.TrimSpace(staged) != "rendered/platform/demo.yaml" {
			t.Fatalf("staged files at editor open = %q", staged)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !opened {
		t.Fatal("VS Code opener was not called")
	}
	if err := prepared.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(workspace); !os.IsNotExist(err) {
		t.Fatalf("temporary workspace still exists after close: %v", err)
	}
}

func runReviewGit(t *testing.T, directory string, args ...string) (string, error) {
	t.Helper()
	command := exec.Command("git", args...)
	command.Dir = directory
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, output)
	}
	return string(output), nil
}

type reviewRenderer struct{}

func (reviewRenderer) Render(_ context.Context, options gitopsdomain.RenderOptions) (gitopsdomain.RenderResult, error) {
	path := filepath.Join(options.Output, "rendered", "platform", "demo.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return gitopsdomain.RenderResult{}, err
	}
	if err := os.WriteFile(path, []byte("rendered\n"), 0o644); err != nil {
		return gitopsdomain.RenderResult{}, err
	}
	return gitopsdomain.RenderResult{Output: options.Output}, nil
}
