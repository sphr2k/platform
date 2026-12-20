package update

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Opt in because this exercises the installed vendir and the real GHCR bundle.
func TestPlatformVendirIntegration(t *testing.T) {
	if os.Getenv("HOMELABCTL_VENDIR_INTEGRATION") != "1" {
		t.Skip("set HOMELABCTL_VENDIR_INTEGRATION=1 to exercise vendir against GHCR")
	}
	for _, missing := range []bool{false, true} {
		name := "coherent update"
		if missing {
			name = "missing content"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeDiscoveredFixture(t, root)
			if !missing {
				data, _ := os.ReadFile(filepath.Join(root, "vendir.yml"))
				config := strings.Replace(string(data), "imgpkgBundle:", "imgpkgBundle: &hpc", 1)
				config = strings.Replace(config, "imgpkgBundle:\n      image: ghcr.io/sphr2k/homelab-platform-components-bundle:v0.82.0", "imgpkgBundle: *hpc", 1)
				config = strings.Replace(config, "newRootPath: config", "lazy: true\n    newRootPath: config", 1)
				writeFixtureFile(t, root, "vendir.yml", config)
			}
			if missing {
				data, _ := os.ReadFile(filepath.Join(root, "vendir.yml"))
				writeFixtureFile(t, root, "vendir.yml", strings.Replace(string(data), "config/crd/bases/**", "config/does-not-exist/**", 1))
			}
			before, _ := snapshotPlatformTree(root)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			op := PlatformOperation{RepoRoot: root}
			prepared, err := op.Prepare(ctx, nil)
			after, _ := snapshotPlatformTree(root)
			if !reflect.DeepEqual(before, after) {
				t.Fatal("real vendir plan changed source")
			}
			if missing {
				if prepared != nil {
					prepared.Close()
				}
				if err == nil || !strings.Contains(err.Error(), "vendor/crds") {
					t.Fatalf("missing consumer error = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer prepared.Close()
			if len(prepared.Plan.Consumers) != 3 || prepared.Plan.Empty() {
				t.Fatalf("plan = %+v", prepared.Plan)
			}
			for _, consumer := range prepared.Plan.Consumers {
				entries, err := os.ReadDir(filepath.Join(prepared.workspace, consumer.Path))
				if err != nil || len(entries) == 0 {
					t.Fatalf("consumer %s was not materialized: %v", consumer.Path, err)
				}
				if consumer.Next != prepared.Plan.Next {
					t.Fatalf("inconsistent consumer %+v", consumer)
				}
			}
			if _, err := op.ApplyPrepared(ctx, prepared, nil); err != nil {
				t.Fatal(err)
			}
			current, err := PlatformBundleRef(filepath.Join(root, "vendir.lock.yml"))
			if err != nil || current != prepared.Plan.Next {
				t.Fatalf("current = %q, err = %v", current, err)
			}
			next, err := op.Prepare(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer next.Close()
			if !next.Plan.Empty() {
				t.Fatalf("already-current plan changed files: %+v", next.Plan.Changes)
			}
			got, _ := os.ReadFile(filepath.Join(root, "arbitrary/new-category/unrelated/preserve.txt"))
			if string(got) != "untouched" {
				t.Fatal("unrelated content changed")
			}
		})
	}
}
