package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func appsVendirFixture(t *testing.T) (string, AppsPlan) {
	t.Helper()
	root := t.TempDir()
	writeFixtureFile(t, root, "vendir.yml", `apiVersion: vendir.k14s.io/v1alpha1
kind: Config
directories:
- path: vendor/charts/example
  contents:
  - path: chart
    helmChart:
      name: example
      repository:
        url: oci://ghcr.io/example/charts
      # update: source=docker dep=ghcr.io/example/charts/example name=Example
      version: 1.2.3
  - path: unrelated
    inline:
      paths:
        keep.txt: {text: untouched}
- path: vendor/crds/runner
  contents:
  - path: .
    git:
      url: https://github.com/example/runner
      # update: source=git dep=https://github.com/example/runner name=Runner
      ref: v1.2.3
`)
	writeFixtureFile(t, root, "vendor/charts/example/unrelated/keep.txt", "untouched")
	markers, err := DiscoverMarkers(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(markers) != 2 {
		t.Fatalf("markers = %#v", markers)
	}
	plan := AppsPlan{}
	for _, marker := range markers {
		latest := "1.2.4"
		if marker.FieldKind == FieldRef {
			latest = "v1.2.4"
		}
		plan.Changes = append(plan.Changes, Change{Marker: marker, Latest: latest})
	}
	return root, plan
}

func TestAppsApplySyncsOnlyChangedVendirContents(t *testing.T) {
	root, plan := appsVendirFixture(t)
	calls := 0
	operation := AppsOperation{RepoRoot: root, Run: func(_ context.Context, directory string, _ []string, name string, args ...string) ([]byte, []byte, error) {
		calls++
		want := []string{"sync", "--chdir", directory, "--lazy=false", "--lock-file", "vendir.lock.yml", "--directory", "vendor/charts/example/chart", "--directory", "vendor/crds/runner"}
		if directory == root || name != "vendir" || !reflect.DeepEqual(args, want) {
			t.Fatalf("directory=%s name=%s args=%v", directory, name, args)
		}
		config, err := os.ReadFile(filepath.Join(directory, "vendir.yml"))
		if err != nil || !strings.Contains(string(config), "version: 1.2.4") || !strings.Contains(string(config), "ref: v1.2.4") {
			t.Fatalf("vendir ran before pins were updated: config=%s error=%v", config, err)
		}
		writeFixtureFile(t, directory, "vendor/charts/example/chart/crds/example.yaml", "new CRD")
		writeFixtureFile(t, directory, "vendir.lock.yml", "new lock")
		return nil, nil, nil
	}}
	result, err := operation.Apply(context.Background(), plan)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("vendir calls = %d, want 1", calls)
	}
	if result.Targets != 2 || result.Files != 1 {
		t.Fatalf("result = %#v", result)
	}
	wantPaths := []string{"vendor/charts/example/chart", "vendor/crds/runner", "vendir.lock.yml"}
	if !reflect.DeepEqual(result.SyncedPaths, wantPaths) {
		t.Fatalf("synced paths = %v, want %v", result.SyncedPaths, wantPaths)
	}
	untouched, err := os.ReadFile(filepath.Join(root, "vendor/charts/example/unrelated/keep.txt"))
	if err != nil || string(untouched) != "untouched" {
		t.Fatalf("unrelated content=%s error=%v", untouched, err)
	}
}

func TestAppsApplyRespectsVendirCancellationAndTimeout(t *testing.T) {
	for _, scenario := range []string{"cancel", "timeout"} {
		t.Run(scenario, func(t *testing.T) {
			root, plan := appsVendirFixture(t)
			before, err := snapshotPlatformTree(root)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			operation := AppsOperation{RepoRoot: root, Timeout: 10 * time.Millisecond, Run: func(runContext context.Context, directory string, _ []string, _ string, _ ...string) ([]byte, []byte, error) {
				writeFixtureFile(t, directory, "vendor/charts/example/chart/partial.yaml", "partial download")
				writeFixtureFile(t, directory, "vendir.lock.yml", "partial lock")
				if scenario == "cancel" {
					cancel()
				}
				select {
				case <-runContext.Done():
					return nil, nil, errors.New("process killed")
				case <-time.After(time.Second):
					return nil, nil, errors.New("context was not propagated")
				}
			}}
			_, err = operation.Apply(ctx, plan)
			want := context.Canceled
			if scenario == "timeout" {
				want = context.DeadlineExceeded
			}
			if !errors.Is(err, want) {
				t.Fatalf("error = %v, want %v", err, want)
			}
			after, err := snapshotPlatformTree(root)
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("canceled sync modified checkout: error=%v", err)
			}
		})
	}
}

func TestAppsApplyRejectsCanceledContextBeforeWriting(t *testing.T) {
	root, plan := appsVendirFixture(t)
	before, err := os.ReadFile(filepath.Join(root, "vendir.yml"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = (AppsOperation{RepoRoot: root}).Apply(ctx, plan)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v", err)
	}
	after, err := os.ReadFile(filepath.Join(root, "vendir.yml"))
	if err != nil || string(after) != string(before) {
		t.Fatalf("canceled operation changed pins: error=%v", err)
	}
}

func TestAppsApplyRejectsVendirMarkerOutsideContent(t *testing.T) {
	root := t.TempDir()
	writeFixtureFile(t, root, "vendir.yml", "apiVersion: vendir.k14s.io/v1alpha1\nkind: Config\nversion: 1.2.3\ndirectories: []\n")
	plan := AppsPlan{Changes: []Change{{Marker: Marker{File: "vendir.yml", Line: 3, Current: "1.2.3", FieldKind: FieldTag}, Latest: "1.2.4"}}}
	_, err := (AppsOperation{RepoRoot: root}).Apply(context.Background(), plan)
	if err == nil || !strings.Contains(err.Error(), "vendir.yml:3") {
		t.Fatalf("error = %v", err)
	}
	data, err := os.ReadFile(filepath.Join(root, "vendir.yml"))
	if err != nil || !strings.Contains(string(data), "version: 1.2.3") {
		t.Fatalf("invalid vendir target was modified: data=%s error=%v", data, err)
	}
}

func TestAppsApplyPropagatesVendirFailure(t *testing.T) {
	root, plan := appsVendirFixture(t)
	failure := errors.New("download failed")
	operation := AppsOperation{RepoRoot: root, Run: func(context.Context, string, []string, string, ...string) ([]byte, []byte, error) {
		return nil, []byte("registry unavailable"), failure
	}}
	result, err := operation.Apply(context.Background(), plan)
	if !errors.Is(err, failure) || !strings.Contains(err.Error(), "vendir") || !strings.Contains(err.Error(), "registry unavailable") {
		t.Fatalf("error = %v", err)
	}
	if result.Targets != 0 || len(result.SyncedPaths) != 0 {
		t.Fatalf("failed sync result = %#v", result)
	}
}

func TestAppsApplyFailureLeavesCheckoutUnchangedAndRetrySucceeds(t *testing.T) {
	root, plan := appsVendirFixture(t)
	writeFixtureFile(t, root, "vendir.lock.yml", "old lock\n")
	writeFixtureFile(t, root, "vendor/charts/example/chart/Chart.yaml", "old chart\n")
	writeFixtureFile(t, root, "vendor/charts/example/chart/obsolete.yaml", "obsolete CRD\n")
	writeFixtureFile(t, root, "cluster/apps/example/values.yaml", "tag: 1.2.3\n")
	plan.Changes = append(plan.Changes, Change{Marker: Marker{File: "cluster/apps/example/values.yaml", Line: 1, FieldKind: FieldTag, Current: "1.2.3"}, Latest: "1.2.4"})
	before, err := snapshotPlatformTree(root)
	if err != nil {
		t.Fatal(err)
	}
	attempts := 0
	operation := AppsOperation{RepoRoot: root, Run: func(_ context.Context, directory string, _ []string, _ string, _ ...string) ([]byte, []byte, error) {
		attempts++
		writeFixtureFile(t, directory, "vendor/charts/example/chart/Chart.yaml", "new chart\n")
		writeFixtureFile(t, directory, "vendor/charts/example/chart/crds/example.yaml", "new CRD\n")
		writeFixtureFile(t, directory, "vendir.lock.yml", "new lock\n")
		if err := os.Remove(filepath.Join(directory, "vendor/charts/example/chart/obsolete.yaml")); err != nil {
			t.Fatal(err)
		}
		if attempts == 1 {
			return nil, nil, errors.New("partial download failed")
		}
		return nil, nil, nil
	}}
	if _, err := operation.Apply(context.Background(), plan); err == nil {
		t.Fatal("failed download was reported as successful")
	}
	afterFailure, err := snapshotPlatformTree(root)
	if err != nil || !reflect.DeepEqual(before, afterFailure) {
		t.Fatalf("failed sync modified checkout: error=%v", err)
	}
	result, err := operation.Apply(context.Background(), plan)
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if attempts != 2 || result.Targets != 3 || len(result.SyncedPaths) == 0 {
		t.Fatalf("attempts=%d result=%#v", attempts, result)
	}
	for path, want := range map[string]string{
		"vendor/charts/example/chart/Chart.yaml":        "new chart\n",
		"vendor/charts/example/chart/crds/example.yaml": "new CRD\n",
		"vendir.lock.yml":                          "new lock\n",
		"cluster/apps/example/values.yaml":         "tag: 1.2.4\n",
		"vendor/charts/example/unrelated/keep.txt": "untouched",
	} {
		data, err := os.ReadFile(filepath.Join(root, path))
		if err != nil || string(data) != want {
			t.Fatalf("%s = %q, want %q; error=%v", path, data, want, err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "vendor/charts/example/chart/obsolete.yaml")); !os.IsNotExist(err) {
		t.Fatalf("obsolete vendor file was not removed: %v", err)
	}
}

func TestAppsApplyRejectsCheckoutEditsDuringSync(t *testing.T) {
	root, plan := appsVendirFixture(t)
	before, err := snapshotPlatformTree(root)
	if err != nil {
		t.Fatal(err)
	}
	userConfig := strings.Replace(string(before["vendir.yml"].Data), "version: 1.2.3", "version: 9.9.9", 1)
	operation := AppsOperation{RepoRoot: root, Run: func(_ context.Context, directory string, _ []string, _ string, _ ...string) ([]byte, []byte, error) {
		writeFixtureFile(t, directory, "vendor/charts/example/chart/crds/example.yaml", "new CRD")
		writeFixtureFile(t, directory, "vendir.lock.yml", "new lock")
		writeFixtureFile(t, root, "vendir.yml", userConfig)
		return nil, nil, nil
	}}
	if _, err := operation.Apply(context.Background(), plan); err == nil || !strings.Contains(err.Error(), "vendir.yml") {
		t.Fatalf("concurrent checkout edit was not rejected: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(root, "vendir.yml"))
	if err != nil || string(data) != userConfig {
		t.Fatalf("user config was overwritten: error=%v", err)
	}
	after, err := snapshotPlatformTree(root)
	delete(before, "vendir.yml")
	delete(after, "vendir.yml")
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("staged output was published despite concurrent edits: error=%v", err)
	}
}

func TestAppsApplySkipsVendirForNonVendirAndNoopChanges(t *testing.T) {
	for _, scenario := range []string{"non-vendir", "no changes", "same version"} {
		t.Run(scenario, func(t *testing.T) {
			root, plan := appsVendirFixture(t)
			switch scenario {
			case "non-vendir":
				writeFixtureFile(t, root, "values.yaml", "tag: 1.2.3\n")
				plan.Changes = []Change{{Marker: Marker{File: "values.yaml", Line: 1, FieldKind: FieldTag, Current: "1.2.3"}, Latest: "1.2.4"}}
			case "no changes":
				plan.Changes = nil
			case "same version":
				for i := range plan.Changes {
					plan.Changes[i].Latest = plan.Changes[i].Current
				}
			}
			operation := AppsOperation{RepoRoot: root, Run: func(context.Context, string, []string, string, ...string) ([]byte, []byte, error) {
				t.Fatal("unexpected vendir sync")
				return nil, nil, nil
			}}
			if _, err := operation.Apply(context.Background(), plan); err != nil {
				t.Fatal(err)
			}
		})
	}
}
