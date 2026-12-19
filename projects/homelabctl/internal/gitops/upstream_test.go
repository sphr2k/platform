package gitops

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func upstreamFixture(t *testing.T) (remote, local, producer string) {
	t.Helper()
	root := t.TempDir()
	remote = filepath.Join(root, "remote.git")
	gitTest(t, "init", "--bare", remote)
	producer = filepath.Join(root, "producer")
	gitTest(t, "clone", remote, producer)
	gitTestAt(t, producer, "config", "user.name", "Test")
	gitTestAt(t, producer, "config", "user.email", "test@example.invalid")
	gitTestAt(t, producer, "switch", "-c", "main")
	writeUpstreamFile(t, producer, "README.md", "baseline\n")
	gitTestAt(t, producer, "push", "-u", "origin", "main")
	local = filepath.Join(root, "local")
	gitTest(t, "clone", remote, local)
	gitTestAt(t, local, "checkout", "main")
	gitTestAt(t, local, "config", "user.name", "Test")
	gitTestAt(t, local, "config", "user.email", "test@example.invalid")
	return
}

func writeUpstreamFile(t *testing.T, dir, path, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, path), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	gitTestAt(t, dir, "add", path)
	gitTestAt(t, dir, "commit", "-m", data)
}

func TestSyncCheckoutFastForwardAndUnchanged(t *testing.T) {
	_, local, producer := upstreamFixture(t)
	old, _ := gitOutput(context.Background(), local, "rev-parse", "HEAD")
	writeUpstreamFile(t, producer, "rendered.yaml", "updated by CI\n")
	gitTestAt(t, producer, "push", "origin", "main")
	next, _ := gitOutput(context.Background(), producer, "rev-parse", "HEAD")
	first, err := SyncCheckout(context.Background(), local, "")
	if err != nil {
		t.Fatal(err)
	}
	if first.Before != old || first.Remote != next || first.After != next || !first.Updated {
		t.Fatalf("bad baseline: %+v", first)
	}
	second, err := SyncCheckout(context.Background(), local, "")
	if err != nil {
		t.Fatal(err)
	}
	if second.Updated || second.Before != next || second.After != next {
		t.Fatalf("no-op sync: %+v", second)
	}
}

func TestSyncCheckoutFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		modify func(*testing.T, string, string, string)
	}{
		{"dirty tracked file", func(t *testing.T, _, local, _ string) {
			if err := os.WriteFile(filepath.Join(local, "README.md"), []byte("dirty"), 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"untracked file", func(t *testing.T, _, local, _ string) {
			if err := os.WriteFile(filepath.Join(local, "temp.txt"), []byte("untracked"), 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"wrong branch", func(t *testing.T, _, local, _ string) { gitTestAt(t, local, "switch", "-c", "feature") }},
		{"diverged", func(t *testing.T, _, local, producer string) {
			writeUpstreamFile(t, local, "local.txt", "local commit\n")
			writeUpstreamFile(t, producer, "other.txt", "CI commit\n")
			gitTestAt(t, producer, "push", "origin", "main")
		}},
		{"local ahead", func(t *testing.T, _, local, _ string) { writeUpstreamFile(t, local, "local.txt", "local commit\n") }},
		{"remote unavailable", func(t *testing.T, remote, local, _ string) {
			gitTestAt(t, local, "remote", "set-url", "origin", remote+"/missing")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			remote, local, producer := upstreamFixture(t)
			tc.modify(t, remote, local, producer)
			before, _ := gitOutput(context.Background(), local, "rev-parse", "HEAD")
			_, err := SyncCheckout(context.Background(), local, "")
			if err == nil {
				t.Fatal("unexpected successful sync")
			}
			after, _ := gitOutput(context.Background(), local, "rev-parse", "HEAD")
			if before != after {
				t.Fatalf("failed sync modified HEAD: %s -> %s", before, after)
			}
		})
	}
}

// An outdated local render baseline must be updated before we compute any
// deletion diff. A CI commit adding the same artifact should yield zero changes.
func TestPrepareUsesFreshGitOpsBaselineBeforeRender(t *testing.T) {
	_, local, producer := upstreamFixture(t)
	gitTestAt(t, producer, "config", "user.name", "Test")
	if err := os.MkdirAll(filepath.Join(producer, "rendered", "platform"), 0755); err != nil {
		t.Fatal(err)
	}
	writeUpstreamFile(t, producer, filepath.Join("rendered", "platform", "demo.yaml"), "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\n")
	gitTestAt(t, producer, "push", "origin", "main")
	updated := false
	operation := Operation{
		RepoRoot: local, GitOpsCheckout: local, Renderer: &countingRenderer{},
		Target: "test", GitOpsRepo: "https://example.invalid/gitops.git", KubernetesVersion: "1.37.0",
		SyncLocalCheckout: true, BaselineReporter: func(b CheckoutBaseline) { updated = b.Updated },
	}
	prepared, err := operation.Prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	if !updated {
		t.Fatal("did not update stale local GitOps HEAD")
	}
	if got := prepared.ChangeSet; got.Added != 0 || got.Modified != 0 || got.Deleted != 0 {
		t.Fatalf("stale GitOps yielded spurious render diff: %+v", got)
	}
}

func TestPrepareStopsBeforeRenderIfCheckoutCannotFastForward(t *testing.T) {
	_, local, producer := upstreamFixture(t)
	writeUpstreamFile(t, local, "ours.txt", "local\n")
	writeUpstreamFile(t, producer, "theirs.txt", "CI\n")
	gitTestAt(t, producer, "push", "origin", "main")
	renderer := &countingRenderer{}
	operation := Operation{RepoRoot: local, GitOpsCheckout: local, Renderer: renderer, Target: "test", GitOpsRepo: "https://example.invalid/gitops.git", KubernetesVersion: "1.37.0", SyncLocalCheckout: true}
	if _, err := operation.Prepare(context.Background()); err == nil {
		t.Fatal("divergent local GitOps checkout was accepted")
	}
	if renderer.calls != 0 {
		t.Fatalf("rendered %d times against stale checkout", renderer.calls)
	}
}

func TestSyncCheckoutUsesConfiguredBranch(t *testing.T) {
	_, local, producer := upstreamFixture(t)
	ctx := context.Background()
	gitTestAt(t, producer, "switch", "-c", "k3s")
	writeUpstreamFile(t, producer, "cluster.yaml", "isolated target")
	gitTestAt(t, producer, "push", "origin", "k3s")
	if _, err := SyncCheckout(ctx, local, "k3s"); err == nil {
		t.Fatal("accepted main for a k3s target")
	}
	gitTestAt(t, local, "switch", "-c", "k3s")
	baseline, err := SyncCheckout(ctx, local, "k3s")
	if err != nil {
		t.Fatal(err)
	}
	want, err := gitOutput(ctx, producer, "rev-parse", "HEAD")
	if err != nil || !baseline.Updated || baseline.After != want {
		t.Fatalf("unexpected k3s baseline %+v, want %s: %v", baseline, want, err)
	}
}
