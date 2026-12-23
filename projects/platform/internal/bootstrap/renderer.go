package bootstrap

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/sphr2k/platform/projects/platform/internal/gitops"
)

// GitOpsRenderer invokes the canonical native Go renderer and returns the
// rendered output needed by bootstrap phases.
type GitOpsRenderer struct {
	RepoRoot string
}

type RenderResult struct {
	OutputDir string
	RootApp   string
}

// RenderBootstrap renders the cluster into a temporary GitOps tree.
func (a *GitOpsRenderer) RenderBootstrap(ctx context.Context, kubernetesVersion string) (RenderResult, error) {
	workspace, err := os.MkdirTemp("", "homelab-bootstrap-render-*")
	if err != nil {
		return RenderResult{}, fmt.Errorf("create render workspace: %w", err)
	}
	if err := os.Chmod(workspace, 0o700); err != nil {
		os.RemoveAll(workspace)
		return RenderResult{}, fmt.Errorf("protect render workspace: %w", err)
	}

	renderDir := filepath.Join(workspace, "render")
	_, err = (gitops.Renderer{RepoRoot: a.RepoRoot}).Render(ctx, gitops.RenderOptions{
		Output: renderDir, KubernetesVersion: kubernetesVersion,
	})
	if err != nil {
		os.RemoveAll(workspace)
		return RenderResult{}, fmt.Errorf("render GitOps manifests: %w", err)
	}

	if err := validateRenderTree(renderDir); err != nil {
		os.RemoveAll(workspace)
		return RenderResult{}, err
	}
	return RenderResult{
		OutputDir: renderDir,
		RootApp:   filepath.Join(renderDir, "root-app.yaml"),
	}, nil
}

func validateRenderTree(renderDir string) error {
	rootApp := filepath.Join(renderDir, "root-app.yaml")
	if _, err := os.Stat(rootApp); err != nil {
		return fmt.Errorf("render missing root-app.yaml: %w", err)
	}
	critical := []string{
		filepath.Join(renderDir, "rendered", "platform", "00-argocd"),
		filepath.Join(renderDir, "rendered", "platform", "10-cilium"),
		filepath.Join(renderDir, "rendered", "platform", "10-coredns"),
		filepath.Join(renderDir, "rendered", "platform", "10-cert-manager"),
		filepath.Join(renderDir, "rendered", "platform", "10-external-secrets"),
	}
	for _, dir := range critical {
		if _, err := os.Stat(dir); err != nil {
			return fmt.Errorf("render missing critical component %q: %w", dir, err)
		}
	}
	return nil
}

// Cleanup removes the temporary render workspace.
func (a *GitOpsRenderer) Cleanup(workspace string) error {
	return os.RemoveAll(workspace)
}
