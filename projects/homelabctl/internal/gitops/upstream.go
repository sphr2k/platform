package gitops

import (
	"context"
	"fmt"
	"strings"
)

// CheckoutBaseline records the remote revision used for a local GitOps render.
// Fast-forward-only sync is intentional: GitOps render commits are normally
// pushed by CI, so a local checkout should only be behind origin/main.
type CheckoutBaseline struct {
	Checkout string
	Before   string
	Remote   string
	After    string
	Updated  bool
}

// SyncCheckout updates an existing clean local main checkout to the latest
// origin/main. It never rebases, merges divergent commits, or discards edits.
func SyncCheckout(ctx context.Context, checkout string) (CheckoutBaseline, error) {
	baseline := CheckoutBaseline{Checkout: checkout}
	branch, err := gitOutput(ctx, checkout, "symbolic-ref", "--quiet", "--short", "HEAD")
	if err != nil {
		return baseline, fmt.Errorf("GitOps checkout %s is not on main: %w", checkout, err)
	}
	if strings.TrimSpace(branch) != "main" {
		return baseline, fmt.Errorf("GitOps checkout %s is on branch %q, expected main", checkout, strings.TrimSpace(branch))
	}
	dirty, err := gitOutput(ctx, checkout, "status", "--porcelain", "--untracked-files=normal")
	if err != nil {
		return baseline, fmt.Errorf("inspect GitOps checkout %s: %w", checkout, err)
	}
	if strings.TrimSpace(dirty) != "" {
		return baseline, fmt.Errorf("GitOps checkout %s has local changes; commit or clean them before GitOps plan/apply", checkout)
	}
	baseline.Before, err = gitOutput(ctx, checkout, "rev-parse", "HEAD")
	if err != nil {
		return baseline, err
	}
	// An explicit fetch is necessary even when a local origin/main exists: CI
	// may have just published the next rendered GitOps commit.
	if err = git(ctx, checkout, "fetch", "origin", "main"); err != nil {
		return baseline, fmt.Errorf("fetch GitOps origin/main: %w", err)
	}
	baseline.Remote, err = gitOutput(ctx, checkout, "rev-parse", "FETCH_HEAD")
	if err != nil {
		return baseline, fmt.Errorf("resolve fetched GitOps origin/main: %w", err)
	}
	if err = git(ctx, checkout, "merge", "--ff-only", "FETCH_HEAD"); err != nil {
		return baseline, fmt.Errorf("GitOps checkout cannot fast-forward to origin/main (divergent history): %w", err)
	}
	baseline.After, err = gitOutput(ctx, checkout, "rev-parse", "HEAD")
	if err != nil {
		return baseline, err
	}
	if baseline.After != baseline.Remote {
		return baseline, fmt.Errorf("GitOps checkout did not advance to fetched origin/main")
	}
	baseline.Updated = baseline.Before != baseline.After
	return baseline, nil
}
