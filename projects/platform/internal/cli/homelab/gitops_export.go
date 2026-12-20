package homelab

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

func exportGitOps(workspace, dest string) error {
	if err := os.Mkdir(dest, 0o700); err != nil {
		return err
	}
	if err := os.CopyFS(filepath.Join(dest, "rendered"), os.DirFS(filepath.Join(workspace, "rendered"))); err != nil {
		return err
	}
	root, err := os.ReadFile(filepath.Join(workspace, "root-app.yaml"))
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dest, "root-app.yaml"), root, 0o600)
}

func reviewPatch(ctx context.Context, editor []string, stderr io.Writer, workspace string) error {
	dir, err := os.MkdirTemp("", "gitops-review-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	patch := filepath.Join(dir, "changes.diff")
	diff := exec.CommandContext(ctx, "git", "-C", workspace, "diff", "--cached", "--no-ext-diff", "--no-color", "--binary", "--output="+patch, "HEAD", "--")
	diff.Stderr = stderr
	if err := diff.Run(); err != nil {
		return fmt.Errorf("prepare GitOps diff: %w", err)
	}
	cmd := exec.CommandContext(ctx, editor[0], append(editor[1:], patch)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stderr, stderr
	return cmd.Run()
}
