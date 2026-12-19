package gitops

import (
	"context"
	"fmt"
	"strings"
)

// CheckoutBaseline records the remote revision used for a local GitOps render.
// Fast-forward-only sync is intentional: GitOps render commits are normally
// pushed by CI, so a local checkout should only be behind the configured remote branch.
type CheckoutBaseline struct {
	Checkout string
	Before   string
	Remote   string
	After    string
	Updated  bool
}

// SyncCheckout updates an existing clean checkout to the configured remote branch.
// An empty revision defaults to main. It never rebases, merges divergent commits, or discards edits.
func SyncCheckout(ctx context.Context, checkout, revision string) (CheckoutBaseline, error) {
	baseline := CheckoutBaseline{Checkout: checkout}
	if revision == "" {
		revision = "main"
	}
	ref := "refs/heads/" + revision
	branch, err := gitOutput(ctx, checkout, "symbolic-ref", "--quiet", "HEAD")
	if err != nil {
		return baseline, fmt.Errorf("GitOps checkout %s is detached: %w", checkout, err)
	}
	if strings.TrimSpace(branch) != ref {
		return baseline, fmt.Errorf("GitOps checkout %s is on branch %q, expected %q", checkout, strings.TrimSpace(branch), ref)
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
	// An explicit fetch is necessary even when a remote-tracking ref exists: CI
	// may have just published the next rendered GitOps commit.
	if err = git(ctx, checkout, "fetch", "origin", ref); err != nil {
		return baseline, fmt.Errorf("fetch GitOps origin/%s: %w", revision, err)
	}
	baseline.Remote, err = gitOutput(ctx, checkout, "rev-parse", "FETCH_HEAD")
	if err != nil {
		return baseline, fmt.Errorf("resolve fetched GitOps origin/%s: %w", revision, err)
	}
	if err = git(ctx, checkout, "merge", "--ff-only", "FETCH_HEAD"); err != nil {
		return baseline, fmt.Errorf("GitOps checkout cannot fast-forward to origin/%s (divergent history): %w", revision, err)
	}
	baseline.After, err = gitOutput(ctx, checkout, "rev-parse", "HEAD")
	if err != nil {
		return baseline, err
	}
	if baseline.After != baseline.Remote {
		return baseline, fmt.Errorf("GitOps checkout did not advance to fetched origin/%s", revision)
	}
	baseline.Updated = baseline.Before != baseline.After
	return baseline, nil
}
