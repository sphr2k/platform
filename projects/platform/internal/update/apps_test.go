package update

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportReceiverOwnsDynamicInProcessEndpoint(t *testing.T) {
	receiver, err := startReportReceiver()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close(context.Background()) })

	response, err := http.Get(receiver.URL() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var health map[string]bool
	if err := json.NewDecoder(response.Body).Decode(&health); err != nil {
		t.Fatal(err)
	}
	if !health["ok"] {
		t.Fatalf("health = %#v", health)
	}
}

func TestApplyChangesPatchesVersionsWithoutDroppingImageDigest(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "values.yaml")
	if err := os.WriteFile(path, []byte("tag: \"1.2.3\"\nimage: ghcr.io/example/app:1.2.3@sha256:abc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	changes := []Change{
		{Marker: Marker{File: "values.yaml", Line: 1, FieldKind: FieldTag, Current: "1.2.3", Quoted: true}, Latest: "1.2.4"},
		{Marker: Marker{File: "values.yaml", Line: 2, FieldKind: FieldImageRef, Current: "1.2.3"}, Latest: "1.2.4"},
	}

	result, err := ApplyChanges(root, changes)
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := "tag: \"1.2.4\"\nimage: ghcr.io/example/app:1.2.4@sha256:abc\n"
	if string(content) != want || result.Targets != 2 || result.Files != 1 {
		t.Fatalf("content=%q result=%#v", content, result)
	}
}

func TestApplyChangesPreservesQuotedImageReference(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "values.yaml")
	if err := os.WriteFile(path, []byte("image: \"ghcr.io/example/app:1.2.3@sha256:abc\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := ApplyChanges(root, []Change{{
		Marker: Marker{File: "values.yaml", Line: 1, FieldKind: FieldImageRef, Current: "1.2.3", Quoted: true},
		Latest: "1.2.4",
	}})
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "image: \"ghcr.io/example/app:1.2.4@sha256:abc\"\n" {
		t.Fatalf("content = %q", content)
	}
}

func TestApplyChangesRejectsTargetChangedAfterPlan(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "values.yaml")
	if err := os.WriteFile(path, []byte("tag: 9.9.9\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := ApplyChanges(root, []Change{{
		Marker: Marker{File: "values.yaml", Line: 1, FieldKind: FieldTag, Current: "1.2.3"},
		Latest: "1.2.4",
	}})
	if err == nil || !strings.Contains(err.Error(), "changed since planning") {
		t.Fatalf("error = %v", err)
	}
}

func TestAppsOperationBuildsPlanFromNativeReportReceiver(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "cluster", "apps", "10-example", "values.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("# update: source=docker dep=ghcr.io/example/app name=Example\ntag: 1.2.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runner := func(_ context.Context, _ string, env []string, name string, args ...string) ([]byte, []byte, error) {
		if name != "updatecli" {
			return nil, nil, fmt.Errorf("unexpected binary %s", name)
		}
		if argumentValue(args, "--reportAPI") != "" {
			t.Fatal("removed --reportAPI flag must not be used")
		}
		reportURL := environmentValue(env, "UPDATECLI_UDASH_API_URL")
		if reportURL == "" {
			t.Fatal("local report endpoint missing from environment")
		}
		report := []byte(`{"ID":"report-1","Name":"Homelab Updatecli","Result":"✔","Sources":{"source001-example":{"Name":"Example","Result":"✔","Information":"1.2.4"}}}`)
		response, err := http.Post(reportURL+"/pipeline/reports", "application/json", bytes.NewReader(report))
		if err != nil {
			return nil, nil, err
		}
		defer response.Body.Close()
		return nil, nil, nil
	}

	plan, err := (AppsOperation{RepoRoot: root, Binary: "updatecli", Run: runner}).Plan(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Changes) != 1 || plan.Changes[0].Current != "1.2.3" || plan.Changes[0].Latest != "1.2.4" {
		t.Fatalf("plan = %#v", plan)
	}
}

func argumentValue(args []string, name string) string {
	for index := range args {
		if args[index] == name && index+1 < len(args) {
			return args[index+1]
		}
	}
	return ""
}
