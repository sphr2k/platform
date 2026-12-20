package gitops

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestPostprocessFixturePreservesSemanticRenderContract(t *testing.T) {
	t.Parallel()
	fixture := filepath.Join("testdata", "postprocess", "basic")
	output := t.TempDir()

	_, err := Postprocess(context.Background(), PostprocessOptions{
		CompilerOutput: filepath.Join(fixture, "input"),
		SourceRoot:     filepath.Join(fixture, "source"),
		Output:         output,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertSemanticTreeEqual(t, filepath.Join(fixture, "expected"), output)
}

func TestPhaseDocumentsUsesNestedCompilerOutputs(t *testing.T) {
	root := t.TempDir()
	child := filepath.Join(root, "controller")
	if err := os.MkdirAll(child, 0700); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{
		"kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n",
		"deployment.yaml":    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: source\n",
		".rendered.yml":      "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: rendered\n",
	} {
		if err := os.WriteFile(filepath.Join(child, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	docs, err := phaseDocuments(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 1 || docs[0]["metadata"].(map[string]any)["name"] != "rendered" {
		t.Fatalf("expected only compiled deployment, got %#v", docs)
	}
}

func TestRunKluctlUsesAnonymousCredentialEnvironment(t *testing.T) {
	root := t.TempDir()
	marker := filepath.Join(root, "marker")
	script := filepath.Join(root, "kluctl")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"+
		"test \"$HOME\" != \"$ORIGINAL_HOME\" || exit 10\n"+
		"test \"$(cat \"$DOCKER_CONFIG/config.json\")\" = '{\"auths\":{}}' || exit 11\n"+
		"test \"$(cat \"$HELM_REGISTRY_CONFIG\")\" = '{\"auths\":{}}' || exit 12\n"+
		"touch \"$MARKER\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ORIGINAL_HOME", os.Getenv("HOME"))
	t.Setenv("MARKER", marker)

	err := runKluctl(context.Background(), script, root, "clastix", filepath.Join(root, "render"), "1.33.10", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("compiler did not run: %v", err)
	}
}

func TestRenderEventWriterReportsCompleteKluctlLines(t *testing.T) {
	var events []RenderEvent
	writer := newRenderEventWriter(func(event RenderEvent) { events = append(events, event) })
	if _, err := writer.Write([]byte("Pulling Helm Chart cilium 1.20.1\nRendering Helm Charts\n")); err != nil {
		t.Fatal(err)
	}
	writer.Flush()
	if len(events) != 2 {
		t.Fatalf("events = %#v, want two complete lines", events)
	}
	if events[0].Section != "Kluctl" || events[0].Level != "success" || events[0].Label != "Pulling Helm Chart cilium 1.20.1" {
		t.Fatalf("first event = %#v", events[0])
	}
	if events[1].Label != "Rendering Helm Charts" {
		t.Fatalf("second event = %#v", events[1])
	}
}

func TestRenderRequiresResolvedTargetConfiguration(t *testing.T) {
	_, err := (Renderer{RepoRoot: t.TempDir()}).Render(context.Background(), RenderOptions{
		Target: "clastix",
		Output: t.TempDir(),
	})
	if err == nil || !strings.Contains(err.Error(), "GitOps repository") {
		t.Fatalf("Render() error = %v, want unresolved target configuration error", err)
	}
}

func TestChangeSetBlocksMassDeletes(t *testing.T) {
	t.Parallel()
	paths := make([]string, maxRenderDeletions)
	for index := range paths {
		paths[index] = "D\trendered/platform/demo/" + strconv.Itoa(index) + ".yaml"
	}
	if changeSet := summarizePaths(paths); changeSet.BlockingRisk != "" {
		t.Fatalf("deletion limit should be allowed: %#v", changeSet)
	}

	paths = append(paths, "D\trendered/platform/demo/over-limit.yaml")
	changeSet := summarizePaths(paths)
	if changeSet.BlockingRisk == "" {
		t.Fatalf("mass delete was not blocked: %#v", changeSet)
	}
}

func TestSynchronizeSemanticArtifactsKeepsEquivalentBaselineBytes(t *testing.T) {
	baseline := t.TempDir()
	rendered := t.TempDir()
	path := filepath.Join("rendered", "platform", "10-demo", "configmaps.yaml")
	baselineContent := []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\ndata:\n  config: |\n    value\n")
	renderedContent := []byte("kind: ConfigMap\napiVersion: v1\nmetadata:\n  name: demo\ndata:\n  config: value\n")
	for root, content := range map[string][]byte{baseline: baselineContent, rendered: renderedContent} {
		file := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if !semanticYAMLEqual(baselineContent, renderedContent) {
		t.Fatalf("fixture documents are not semantically equal: %#v != %#v", decodeForTest(t, baselineContent), decodeForTest(t, renderedContent))
	}
	if err := preserveSemanticNoops(baseline, rendered); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(rendered, path))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, baselineContent) {
		t.Fatalf("equivalent file was rewritten: %q", got)
	}
}

func decodeForTest(t *testing.T, content []byte) []map[string]any {
	t.Helper()
	documents, ok := decodeSemanticDocuments(content)
	if !ok {
		t.Fatal("could not decode fixture")
	}
	normalizeSemanticDocuments(documents)
	return documents
}

func TestSeedRenderLinksKeepsVendorInsideBarrier(t *testing.T) {
	t.Parallel()
	repository := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repository, "vendor", "input"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repository, "charts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repository, "vendor", "input", "resource.yaml"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "render")
	if err := seedRenderLinks(repository, output); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(filepath.Join(output, "0", "vendor", "input", "resource.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	barrier, err := filepath.EvalSymlinks(filepath.Join(output, "0"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(resolved, barrier+string(os.PathSeparator)) {
		t.Fatalf("vendor resolved outside barrier: %s", resolved)
	}
}

func TestSplitPhaseNamesExpandsTrueToEveryPhase(t *testing.T) {
	t.Parallel()
	source := t.TempDir()
	path := filepath.Join(source, "kluctl", "platform", "05-crds", "application-overrides.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("render:\n  splitApps: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := splitPhaseNames(source, "platform", "05-crds", []phase{{phase: "01-envoy-gateway"}, {phase: "01-cilium"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(result) != 2 {
		t.Fatalf("split phases = %#v", result)
	}
}

// This is the small, opt-in compatibility fixture for the checked-out
// homelab repository. CI remains fully network-free and uses static fixtures;
// maintainers enable it before changing the Go postprocessor.
func TestHomelabCompatibilityFixture(t *testing.T) {
	if os.Getenv("HOMELAB_RENDER_COMPAT") != "1" {
		t.Skip("set HOMELAB_RENDER_COMPAT=1 to compare the local GitOps fixture")
	}
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	gitopsRoot := filepath.Join(filepath.Dir(repoRoot), "homelab-gitops")
	if _, err := os.Stat(gitopsRoot); err != nil {
		t.Skipf("local GitOps fixture is unavailable: %v", err)
	}
	output := t.TempDir()
	_, err = (Renderer{RepoRoot: repoRoot}).Render(context.Background(), RenderOptions{
		Target: "clastix", Output: output, GitOpsRepo: "https://github.com/sphr2k/homelab-gitops.git",
		GitOpsRevision: "main", KubernetesVersion: "1.34.3",
	})
	if err != nil {
		t.Fatal(err)
	}
	assertSemanticArtifactsEqual(t, gitopsRoot, output, []string{"rendered", "root-app.yaml"})
}

func assertSemanticArtifactsEqual(t *testing.T, wantRoot, gotRoot string, artifacts []string) {
	t.Helper()
	for _, artifact := range artifacts {
		want := filepath.Join(wantRoot, artifact)
		got := filepath.Join(gotRoot, artifact)
		if info, err := os.Stat(want); err != nil {
			t.Fatalf("expected artifact %s: %v", artifact, err)
		} else if info.IsDir() {
			assertSemanticTreeEqual(t, want, got)
			continue
		}
		wantContent, err := os.ReadFile(want)
		if err != nil {
			t.Fatal(err)
		}
		gotContent, err := os.ReadFile(got)
		if err != nil {
			t.Fatal(err)
		}
		wantDocs := decodeDocuments(t, wantContent)
		gotDocs := decodeDocuments(t, gotContent)
		normalizeDocuments(wantDocs)
		normalizeDocuments(gotDocs)
		sortDocuments(wantDocs)
		sortDocuments(gotDocs)
		if !reflect.DeepEqual(wantDocs, gotDocs) {
			t.Fatalf("semantic mismatch for %s: %s", artifact, firstDifference(wantDocs, gotDocs, "documents"))
		}
	}
}

func assertSemanticTreeEqual(t *testing.T, wantRoot, gotRoot string) {
	t.Helper()
	paths := func(root string) []string {
		var found []string
		if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.IsDir() {
				rel, err := filepath.Rel(root, path)
				if err != nil {
					return err
				}
				found = append(found, rel)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		sort.Strings(found)
		return found
	}
	wantPaths, gotPaths := paths(wantRoot), paths(gotRoot)
	if !reflect.DeepEqual(wantPaths, gotPaths) {
		t.Fatalf("output paths mismatch\nwant: %v\n got: %v", wantPaths, gotPaths)
	}
	for _, rel := range wantPaths {
		want, err := os.ReadFile(filepath.Join(wantRoot, rel))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(gotRoot, rel))
		if err != nil {
			t.Fatal(err)
		}
		wantDocs := decodeDocuments(t, want)
		gotDocs := decodeDocuments(t, got)
		normalizeDocuments(wantDocs)
		normalizeDocuments(gotDocs)
		sortDocuments(wantDocs)
		sortDocuments(gotDocs)
		if !reflect.DeepEqual(wantDocs, gotDocs) {
			t.Fatalf("semantic mismatch for %s: %s", rel, firstDifference(wantDocs, gotDocs, "documents"))
		}
	}
}

func firstDifference(want, got any, path string) string {
	if reflect.DeepEqual(want, got) {
		return ""
	}
	wantText, wantIsText := want.(string)
	gotText, gotIsText := got.(string)
	if wantIsText && gotIsText {
		limit := len(wantText)
		if len(gotText) < limit {
			limit = len(gotText)
		}
		for index := 0; index < limit; index++ {
			if wantText[index] != gotText[index] {
				return fmt.Sprintf("%s byte %d want=%q got=%q", path, index, wantText[index:index+1], gotText[index:index+1])
			}
		}
		return fmt.Sprintf("%s length want=%d got=%d", path, len(wantText), len(gotText))
	}
	wantDocuments, wantAreDocuments := want.([]map[string]any)
	gotDocuments, gotAreDocuments := got.([]map[string]any)
	if wantAreDocuments && gotAreDocuments {
		if len(wantDocuments) != len(gotDocuments) {
			return fmt.Sprintf("%s length want=%d got=%d", path, len(wantDocuments), len(gotDocuments))
		}
		for index := range wantDocuments {
			if difference := firstDifference(wantDocuments[index], gotDocuments[index], fmt.Sprintf("%s[%d]", path, index)); difference != "" {
				return difference
			}
		}
	}
	wantMap, wantIsMap := want.(map[string]any)
	gotMap, gotIsMap := got.(map[string]any)
	if wantIsMap && gotIsMap {
		keys := make([]string, 0, len(wantMap)+len(gotMap))
		seen := map[string]struct{}{}
		for key := range wantMap {
			seen[key] = struct{}{}
			keys = append(keys, key)
		}
		for key := range gotMap {
			if _, ok := seen[key]; !ok {
				keys = append(keys, key)
			}
		}
		sort.Strings(keys)
		for _, key := range keys {
			if difference := firstDifference(wantMap[key], gotMap[key], path+"."+key); difference != "" {
				return difference
			}
		}
	}
	wantList, wantIsList := want.([]any)
	gotList, gotIsList := got.([]any)
	if wantIsList && gotIsList {
		if len(wantList) != len(gotList) {
			return fmt.Sprintf("%s length want=%d got=%d", path, len(wantList), len(gotList))
		}
		for index := range wantList {
			if difference := firstDifference(wantList[index], gotList[index], fmt.Sprintf("%s[%d]", path, index)); difference != "" {
				return difference
			}
		}
	}
	return fmt.Sprintf("%s want=%v got=%v", path, want, got)
}

func sortDocuments(documents []map[string]any) {
	sort.Slice(documents, func(i, j int) bool { return documentSortKey(documents[i]) < documentSortKey(documents[j]) })
}

func normalizeDocuments(documents []map[string]any) {
	for _, document := range documents {
		normalizeScalarEncoding(document)
		if _, clusterScoped := clusterScopedKinds[stringValue(document["kind"])]; !clusterScoped {
			continue
		}
		metadata, _ := document["metadata"].(map[string]any)
		delete(metadata, "namespace")
	}
}

// Kluctl's Python-era emitter added incidental surrounding whitespace to some
// literal scalars while yaml.v3 preserves the compiler value. That is encoding
// noise for this compatibility comparison, not a resource-structure contract.
func normalizeScalarEncoding(value any) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if text, ok := child.(string); ok {
				typed[key] = strings.TrimSpace(text)
				continue
			}
			normalizeScalarEncoding(child)
		}
	case []any:
		for _, child := range typed {
			normalizeScalarEncoding(child)
		}
	}
}

func decodeDocuments(t *testing.T, content []byte) []map[string]any {
	t.Helper()
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	var docs []map[string]any
	for {
		var document map[string]any
		err := decoder.Decode(&document)
		if err == io.EOF {
			return docs
		}
		if err != nil {
			t.Fatal(err)
		}
		docs = append(docs, document)
	}
}

func TestTransformDropsCompilerMetadataOnly(t *testing.T) {
	labels := map[string]any{"kluctl.io/discriminator": "cluster", "kluctl.io/tag-0": "platform", "app": "dns"}
	annotations := map[string]any{"kluctl.io/helm-install-namespace": "system", "kluctl.io/deployment-item-dir": "path", "argocd.argoproj.io/sync-wave": "7"}
	data := map[string]any{"kluctl.io/example": "payload"}
	doc := map[string]any{"kind": "ConfigMap", "metadata": map[string]any{"labels": labels, "annotations": annotations}, "data": data}
	transform(doc, "system", 20)
	if len(labels) != 1 || labels["app"] != "dns" || len(annotations) != 1 || annotations["argocd.argoproj.io/sync-wave"] != "7" || data["kluctl.io/example"] != "payload" {
		t.Fatal(doc)
	}
	metadata := map[string]any{"labels": map[string]any{"kluctl.io/tag-2": "workload"}}
	transform(map[string]any{"kind": "Service", "metadata": metadata}, "system", 20)
	if _, ok := metadata["labels"]; ok {
		t.Fatal("empty generated label map retained")
	}
}
