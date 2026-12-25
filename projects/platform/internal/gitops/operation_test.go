package gitops

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type countingRenderer struct {
	calls int
}

func (renderer *countingRenderer) Render(_ context.Context, options RenderOptions) (RenderResult, error) {
	renderer.calls++
	path := filepath.Join(options.Output, "rendered", "platform", "demo.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return RenderResult{}, err
	}
	if err := os.WriteFile(path, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\n"), 0o644); err != nil {
		return RenderResult{}, err
	}
	return RenderResult{Output: options.Output}, nil
}

func TestPublishUsesPreparedRenderWithoutRenderingAgain(t *testing.T) {
	remote := filepath.Join(t.TempDir(), "remote.git")
	gitTest(t, "init", "--bare", remote)

	checkout := filepath.Join(t.TempDir(), "checkout")
	gitTest(t, "clone", remote, checkout)
	gitTestAt(t, checkout, "switch", "-c", "main")
	gitTestAt(t, checkout, "config", "user.name", "Test")
	gitTestAt(t, checkout, "config", "user.email", "test@example.invalid")
	if err := os.WriteFile(filepath.Join(checkout, "README.md"), []byte("baseline\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitTestAt(t, checkout, "add", "README.md")
	gitTestAt(t, checkout, "commit", "-m", "baseline")
	gitTestAt(t, checkout, "push", "-u", "origin", "main")

	source := filepath.Join(t.TempDir(), "source")
	gitTest(t, "init", source)
	gitTestAt(t, source, "config", "user.name", "Test")
	gitTestAt(t, source, "config", "user.email", "test@example.invalid")
	if err := os.WriteFile(filepath.Join(source, "source.txt"), []byte("source\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitTestAt(t, source, "add", "source.txt")
	gitTestAt(t, source, "commit", "-m", "source")

	renderer := &countingRenderer{}
	operation := Operation{
		RepoRoot: source, GitOpsCheckout: checkout, Renderer: renderer,
		KubernetesVersion: "1.34.3",
	}
	prepared, err := operation.Prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	if renderer.calls != 1 {
		t.Fatalf("render calls after prepare = %d, want 1", renderer.calls)
	}
	if _, err := operation.Publish(context.Background(), prepared); err != nil {
		t.Fatal(err)
	}
	if renderer.calls != 1 {
		t.Fatalf("publish rendered %d times, want the prepared render only", renderer.calls)
	}
	if _, err := os.Stat(filepath.Join(checkout, "rendered", "platform", "demo.yaml")); err != nil {
		t.Fatalf("prepared artifact was not published: %v", err)
	}
}

func TestDiffRenderedCountsUntrackedArtifacts(t *testing.T) {
	checkout := t.TempDir()
	gitTest(t, "init", checkout)
	gitTestAt(t, checkout, "config", "user.name", "Test")
	gitTestAt(t, checkout, "config", "user.email", "test@example.invalid")
	if err := os.WriteFile(filepath.Join(checkout, "README.md"), []byte("baseline\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitTestAt(t, checkout, "add", "README.md")
	gitTestAt(t, checkout, "commit", "-m", "baseline")

	path := filepath.Join(checkout, "rendered", "platform", "10-demo", "configmaps.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("apiVersion: v1\nkind: ConfigMap\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	changeSet, err := diffRendered(context.Background(), checkout)
	if err != nil {
		t.Fatal(err)
	}
	if changeSet.Added != 1 || len(changeSet.Paths) != 1 || changeSet.Paths[0] != "A\trendered/platform/10-demo/configmaps.yaml" {
		t.Fatalf("ChangeSet = %#v, want one added render artifact", changeSet)
	}
}

func TestPreparedPlanStagesRenderedChangesWithoutCommitting(t *testing.T) {
	checkout := newGitOpsCheckout(t)
	if err := os.MkdirAll(filepath.Join(checkout, "rendered", "platform"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(checkout, "rendered", "platform", "demo.yaml"), []byte("before\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitTestAt(t, checkout, "add", "rendered")
	gitTestAt(t, checkout, "commit", "-m", "baseline")
	baseline, err := gitOutput(context.Background(), checkout, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(checkout, "rendered", "platform", "demo.yaml"), []byte("after\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(checkout, "README.md"), []byte("unrelated\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	prepared := &PreparedPlan{PlanResult: PlanResult{ChangeSet: ChangeSet{Paths: []string{"M\trendered/platform/demo.yaml"}}}, preview: checkout}
	if err := prepared.StageChanges(context.Background()); err != nil {
		t.Fatal(err)
	}
	staged, err := gitOutput(context.Background(), checkout, "diff", "--cached", "--name-only")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(staged) != "rendered/platform/demo.yaml" {
		t.Fatalf("staged paths = %q, want only the rendered change", staged)
	}
	current, err := gitOutput(context.Background(), checkout, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if current != baseline {
		t.Fatalf("HEAD changed from %q to %q; staging must not commit", baseline, current)
	}
	unstaged, err := gitOutput(context.Background(), checkout, "status", "--porcelain")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(unstaged, " M README.md") {
		t.Fatalf("unrelated file was not left unstaged: %q", unstaged)
	}
}

func TestPreparedPlanRejectsPathsOutsideRenderedOutput(t *testing.T) {
	checkout := newGitOpsCheckout(t)
	if err := os.WriteFile(filepath.Join(checkout, "README.md"), []byte("changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	prepared := &PreparedPlan{
		PlanResult: PlanResult{ChangeSet: ChangeSet{Paths: []string{"M\trendered/../README.md"}}},
		preview:    checkout,
	}
	if err := prepared.StageChanges(context.Background()); err == nil {
		t.Fatal("StageChanges accepted a path outside rendered output")
	}
	staged, err := gitOutput(context.Background(), checkout, "diff", "--cached", "--name-only")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(staged) != "" {
		t.Fatalf("unexpected staged files: %q", staged)
	}
}

func newGitOpsCheckout(t *testing.T) string {
	t.Helper()
	checkout := t.TempDir()
	gitTestAt(t, checkout, "init")
	gitTestAt(t, checkout, "config", "user.name", "Test")
	gitTestAt(t, checkout, "config", "user.email", "test@example.invalid")
	if err := os.WriteFile(filepath.Join(checkout, "README.md"), []byte("baseline\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitTestAt(t, checkout, "add", "README.md")
	gitTestAt(t, checkout, "commit", "-m", "baseline")
	return checkout
}

func gitTest(t *testing.T, arguments ...string) {
	t.Helper()
	if _, err := gitOutput(context.Background(), ".", arguments...); err != nil {
		t.Fatal(err)
	}
}

func gitTestAt(t *testing.T, directory string, arguments ...string) {
	t.Helper()
	if _, err := gitOutput(context.Background(), directory, arguments...); err != nil {
		t.Fatal(err)
	}
}

func TestPublishRejectsRemoteAdvanceAfterReview(t *testing.T) {
	_, local, producer := upstreamFixture(t)
	ctx := context.Background()
	operation := Operation{
		RepoRoot: local, GitOpsCheckout: local, Renderer: &countingRenderer{},
		KubernetesVersion: "1.37.0",
		SyncLocalCheckout: true,
	}
	prepared, err := operation.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	localBefore, err := gitOutput(ctx, local, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	writeUpstreamFile(t, producer, "newer.txt", "other publisher\n")
	gitTestAt(t, producer, "push", "origin", "main")
	if _, err := operation.Publish(ctx, prepared); err == nil {
		t.Fatal("published against a superseded review baseline")
	}
	localAfter, err := gitOutput(ctx, local, "rev-parse", "HEAD")
	if err != nil || localAfter != localBefore {
		t.Fatalf("failed publish changed the local checkout: %q -> %q (%v)", localBefore, localAfter, err)
	}
	if err := git(ctx, local, "fetch", "origin", "main"); err != nil {
		t.Fatal(err)
	}
	if _, err := gitOutput(ctx, local, "show", "FETCH_HEAD:newer.txt"); err != nil {
		t.Fatalf("remote work disappeared: %v", err)
	}
	dirty, err := gitOutput(ctx, local, "status", "--porcelain")
	if err != nil || dirty != "" {
		t.Fatalf("failed publish left local changes: %q (%v)", dirty, err)
	}
}

func TestPublishRejectsRemoteAdvanceDuringPush(t *testing.T) {
	_, local, producer := upstreamFixture(t)
	ctx := context.Background()
	operation := Operation{
		RepoRoot: local, GitOpsCheckout: local, Renderer: &countingRenderer{},
		KubernetesVersion: "1.37.0",
		SyncLocalCheckout: true,
	}
	prepared, err := operation.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	writeUpstreamFile(t, producer, "concurrent.txt", "concurrent publisher\n")
	t.Setenv("GITOPS_TEST_PRODUCER", producer)
	hooks := t.TempDir()
	gitTestAt(t, local, "config", "core.hooksPath", hooks)
	hook := "#!/bin/sh\nunset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE\nexec git -C \"$GITOPS_TEST_PRODUCER\" push origin main\n"
	if err := os.WriteFile(filepath.Join(hooks, "pre-push"), []byte(hook), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := operation.Publish(ctx, prepared); err == nil {
		t.Fatal("concurrent publication was overwritten")
	}
	if err := git(ctx, local, "fetch", "origin", "main"); err != nil {
		t.Fatal(err)
	}
	if _, err := gitOutput(ctx, local, "show", "FETCH_HEAD:concurrent.txt"); err != nil {
		t.Fatalf("concurrent commit not preserved: %v", err)
	}
	if _, err := gitOutput(ctx, local, "show", "HEAD:rendered/platform/demo.yaml"); err == nil {
		t.Fatal("failed publication changed the primary checkout")
	}
}

func TestPublishRejectsChangedReviewedArtifacts(t *testing.T) {
	_, local, _ := upstreamFixture(t)
	ctx := context.Background()
	operation := Operation{
		RepoRoot: local, GitOpsCheckout: local, Renderer: &countingRenderer{},
		KubernetesVersion: "1.37.0",
		SyncLocalCheckout: true,
	}
	prepared, err := operation.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	artifact := filepath.Join(prepared.Workspace(), "rendered", "platform", "demo.yaml")
	if err := os.WriteFile(artifact, []byte("changed after review\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := operation.Publish(ctx, prepared); err == nil || !strings.Contains(err.Error(), "artifacts changed after review") {
		t.Fatalf("publish accepted changed contents: %v", err)
	}
}

func TestRestageDeletionAndDetectRecreation(t *testing.T) {
	dir := newGitOpsCheckout(t)
	file := filepath.Join(dir, "root-app.yaml")
	write := func() {
		t.Helper()
		if err := os.WriteFile(file, []byte("root\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	gitTestAt(t, dir, "add", "root-app.yaml")
	gitTestAt(t, dir, "commit", "-m", "root")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	p := PreparedPlan{PlanResult: PlanResult{ChangeSet: ChangeSet{Paths: []string{"D\troot-app.yaml"}}}, preview: dir}
	stage := func() string {
		t.Helper()
		if err := p.StageChanges(t.Context()); err != nil {
			t.Fatal(err)
		}
		tree, err := gitOutput(t.Context(), dir, "write-tree")
		if err != nil {
			t.Fatal(err)
		}
		return tree
	}
	deleted := stage()
	if stage() != deleted {
		t.Fatal("restaging changed tree")
	}
	write()
	if stage() == deleted {
		t.Fatal("recreated artifact went undetected")
	}
}

type treeRenderer map[string]string

func (r treeRenderer) Render(_ context.Context, options RenderOptions) (RenderResult, error) {
	if err := os.RemoveAll(filepath.Join(options.Output, "rendered")); err != nil {
		return RenderResult{}, err
	}
	for name, content := range r {
		path := filepath.Join(options.Output, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return RenderResult{}, err
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			return RenderResult{}, err
		}
	}
	return RenderResult{Output: options.Output}, nil
}

func TestPrepareLimitsThePublicationToSelectedApps(t *testing.T) {
	_, local, producer := upstreamFixture(t)
	for name, content := range map[string]string{"rendered/apps/10-one/a.yaml": "old", "rendered/apps/20-two/a.yaml": "old", "rendered/apps/20-two/b.yaml": "old", "rendered/platform/argocd-apps/list.yaml": "old"} {
		if err := os.MkdirAll(filepath.Join(producer, filepath.Dir(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		writeUpstreamFile(t, producer, name, content)
	}
	gitTestAt(t, producer, "push", "origin", "main")
	one, three := Component{Scope: "apps", Directory: "10-one", Name: "one"}, Component{Scope: "apps", Directory: "30-three", Name: "three"}
	operation := Operation{RepoRoot: local, GitOpsCheckout: local, KubernetesVersion: "1.37.0", SyncLocalCheckout: true, Only: []Component{one}, Renderer: treeRenderer{
		"rendered/apps/10-one/a.yaml": "new", "rendered/apps/20-two/a.yaml": "new", "rendered/apps/30-three/a.yaml": "new", "rendered/platform/argocd-apps/list.yaml": "new",
	}}
	prepared, err := operation.Prepare(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	staged, err := gitOutput(t.Context(), prepared.Workspace(), "diff", "--cached", "--name-only", "HEAD")
	if err != nil || strings.TrimSpace(staged) != "rendered/apps/10-one/a.yaml" || prepared.ChangeSet.Modified != 1 || len(prepared.ChangeSet.Paths) != 1 {
		t.Fatalf("staged %q, %+v, %v", staged, prepared.ChangeSet, err)
	}
	if status, _ := gitOutput(t.Context(), prepared.Workspace(), "status", "--porcelain"); strings.Count(status, "\n") != 1 {
		t.Fatalf("other changes remain: %s", status)
	}
	operation.Only = []Component{three}
	if _, err := operation.Prepare(t.Context()); err == nil || !strings.Contains(err.Error(), "three") {
		t.Fatal("published an app that is missing in the list of apps", err)
	}
}

func TestMassDeletionNeedsPermission(t *testing.T) {
	_, local, producer := upstreamFixture(t)
	if err := os.MkdirAll(filepath.Join(producer, "rendered/apps/10-one"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range maxRenderDeletions + 1 {
		writeUpstreamFile(t, producer, fmt.Sprintf("rendered/apps/10-one/%d.yaml", i), "old")
	}
	gitTestAt(t, producer, "push", "origin", "main")
	operation := Operation{RepoRoot: local, GitOpsCheckout: local, KubernetesVersion: "1.37.0", SyncLocalCheckout: true, Renderer: treeRenderer{}}
	for _, allowed := range []bool{false, true} {
		operation.AllowMassDeletions = allowed
		prepared, err := operation.Prepare(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if blocked := prepared.ChangeSet.Blocked != ""; blocked == allowed {
			t.Fatalf("allowed=%v blocked=%q", allowed, prepared.ChangeSet.Blocked)
		}
		if _, err := operation.Publish(t.Context(), prepared); !allowed && err == nil {
			t.Fatal("published a blocked plan")
		}
		prepared.Close()
	}
}
