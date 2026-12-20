package update

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const fixtureBundle = "ghcr.io/sphr2k/homelab-platform-components-bundle"
const fixtureDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type fixtureConfig struct {
	Directories []struct {
		Path     string `yaml:"path"`
		Contents []struct {
			Path         string `yaml:"path"`
			ImgpkgBundle *struct {
				Image        string `yaml:"image"`
				TagSelection *struct {
					Semver struct {
						Constraints string `yaml:"constraints"`
					} `yaml:"semver"`
				} `yaml:"tagSelection"`
			} `yaml:"imgpkgBundle"`
		} `yaml:"contents"`
	} `yaml:"directories"`
}

func writeDiscoveredFixture(t *testing.T, root string) {
	t.Helper()
	writeFixtureFile(t, root, "vendir.yml", `apiVersion: vendir.k14s.io/v1alpha1
kind: Config
# keep this comment
x-future-field: retained
directories:
- path: vendor/crds
  contents:
  - path: hpc
    imgpkgBundle:
      image: ghcr.io/sphr2k/homelab-platform-components-bundle
      tagSelection:
        semver:
          constraints: '>0.0.0'
    includePaths: [config/crd/bases/**]
- path: vendor/runtime
  contents:
  - path: main
    imgpkgBundle:
      image: ghcr.io/sphr2k/homelab-platform-components-bundle:v0.82.0
    newRootPath: config
- path: arbitrary/new-category
  contents:
  - path: access
    imgpkgBundle:
      image: ghcr.io/sphr2k/homelab-platform-components-bundle
      tagSelection:
        semver:
          constraints: '=0.83.2'
  - path: unrelated
    inline:
      paths:
        preserve.txt: untouched
`)
	writeFixtureFile(t, root, "vendir.lock.yml", `apiVersion: vendir.k14s.io/v1alpha1
kind: LockConfig
directories:
- path: vendor/crds
  contents:
  - path: hpc
    imgpkgBundle:
      image: ghcr.io/sphr2k/homelab-platform-components-bundle@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      tag: v0.84.5
- path: vendor/runtime
  contents:
  - path: main
    imgpkgBundle:
      image: ghcr.io/sphr2k/homelab-platform-components-bundle@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
      tag: v0.82.0
- path: arbitrary/new-category
  contents:
  - path: access
    imgpkgBundle:
      image: ghcr.io/sphr2k/homelab-platform-components-bundle@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
      tag: v0.83.2
  - path: unrelated
    inline: {}
`)
	writeFixtureFile(t, root, "arbitrary/new-category/unrelated/preserve.txt", "untouched")
}

func writeFixtureFile(t *testing.T, root, path, data string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
}

// Replace only the external vendir/registry boundary; read the actual prepared
// configuration and honor its source selection and directory selectors.
func fixtureVendir(t *testing.T, runs *int) CommandRunner {
	t.Helper()
	return func(_ context.Context, directory string, _ []string, name string, args ...string) ([]byte, []byte, error) {
		*runs++
		if name != "vendir" {
			return nil, nil, fmt.Errorf("unexpected command %s", name)
		}
		configName, lockName := "vendir.yml", "vendir.lock.yml"
		locked := false
		selectors := map[string]bool{}
		for i := 0; i < len(args); i++ {
			switch args[i] {
			case "--file", "-f":
				i++
				configName = args[i]
			case "--lock-file":
				i++
				lockName = args[i]
			case "--directory":
				i++
				selectors[args[i]] = true
			case "--locked":
				locked = true
			}
		}
		configPath := configName
		if !filepath.IsAbs(configPath) {
			configPath = filepath.Join(directory, configPath)
		}
		data, err := os.ReadFile(configPath)
		if err != nil {
			return nil, nil, err
		}
		var config fixtureConfig
		if err := yaml.Unmarshal(data, &config); err != nil {
			return nil, nil, err
		}
		lockPath := lockName
		if !filepath.IsAbs(lockPath) {
			lockPath = filepath.Join(directory, lockPath)
		}
		if locked {
			// A locked sync materializes only the selected HPC consumer roots.
			for _, d := range config.Directories {
				for _, c := range d.Contents {
					if c.ImgpkgBundle == nil || !strings.HasPrefix(c.ImgpkgBundle.Image, fixtureBundle) {
						continue
					}
					path := filepath.ToSlash(filepath.Join(d.Path, c.Path))
					if len(selectors) > 0 && !selectors[path] && !selectors[d.Path] {
						continue
					}
					writeFixtureFile(t, directory, filepath.Join(path, "resolved.txt"), "v0.84.5")
				}
			}
			return nil, nil, nil
		}
		var out strings.Builder
		out.WriteString("apiVersion: vendir.k14s.io/v1alpha1\nkind: LockConfig\ndirectories:\n")
		for _, d := range config.Directories {
			fmt.Fprintf(&out, "- path: %s\n  contents:\n", d.Path)
			for _, c := range d.Contents {
				if c.ImgpkgBundle == nil {
					fmt.Fprintf(&out, "  - path: %s\n    inline: {}\n", c.Path)
					continue
				}
				tag := "v0.84.5"
				if s := c.ImgpkgBundle.TagSelection; s != nil && strings.HasPrefix(s.Semver.Constraints, "=") {
					tag = "v" + strings.TrimPrefix(strings.TrimPrefix(s.Semver.Constraints, "="), "v")
				}
				if strings.Contains(c.ImgpkgBundle.Image, ":v0.82.0") {
					tag = "v0.82.0"
				}
				fmt.Fprintf(&out, "  - path: %s\n    imgpkgBundle:\n      image: %s@sha256:%s\n      tag: %s\n", c.Path, fixtureBundle, fixtureDigest, tag)
			}
		}
		if err := os.WriteFile(lockPath, []byte(out.String()), 0644); err != nil {
			return nil, nil, err
		}
		return nil, nil, nil
	}
}

func TestPlatformPrepareAdvancesAllDeclaredConsumers(t *testing.T) {
	root := t.TempDir()
	writeDiscoveredFixture(t, root)
	before, _ := snapshotPlatformTree(root)
	runs := 0
	op := PlatformOperation{RepoRoot: root, Run: fixtureVendir(t, &runs)}
	prepared, err := op.Prepare(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	after, _ := snapshotPlatformTree(root)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("plan changed source checkout")
	}
	cfg, err := os.ReadFile(filepath.Join(prepared.workspace, "vendir.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var decoded fixtureConfig
	if err := yaml.Unmarshal(cfg, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, d := range decoded.Directories {
		for _, c := range d.Contents {
			if c.ImgpkgBundle == nil {
				continue
			}
			if c.ImgpkgBundle.TagSelection == nil || c.ImgpkgBundle.TagSelection.Semver.Constraints != "=0.84.5" {
				t.Fatalf("consumer %s/%s did not advance: %s", d.Path, c.Path, cfg)
			}
		}
	}
	for _, path := range []string{"vendor/crds/hpc", "vendor/runtime/main", "arbitrary/new-category/access"} {
		got, err := os.ReadFile(filepath.Join(prepared.workspace, path, "resolved.txt"))
		if err != nil || string(got) != "v0.84.5" {
			t.Fatalf("consumer %s was omitted: %q %v", path, got, err)
		}
	}
	if !strings.Contains(string(cfg), "keep this comment") || !strings.Contains(string(cfg), "x-future-field: retained") {
		t.Fatal("lost configuration fields/comments")
	}
	if _, err := op.ApplyPrepared(context.Background(), prepared, nil); err != nil {
		t.Fatal(err)
	}
	if runs != 2 {
		t.Fatalf("expected one target resolution and one locked sync; got %d", runs)
	}
	got, _ := os.ReadFile(filepath.Join(root, "arbitrary/new-category/unrelated/preserve.txt"))
	if string(got) != "untouched" {
		t.Fatal("unrelated content changed")
	}
}

func TestPlatformApplyRejectsUnchangedInputEditedAfterPlan(t *testing.T) {
	root := t.TempDir()
	writeDiscoveredFixture(t, root)
	runs := 0
	op := PlatformOperation{RepoRoot: root, Run: fixtureVendir(t, &runs)}
	prepared, err := op.Prepare(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	// A file present in both snapshots, even if it is not in the diff, is input.
	writeFixtureFile(t, root, "vendor/crds/hpc/local.yaml", "new concurrent input")
	_, err = op.ApplyPrepared(context.Background(), prepared, nil)
	if err == nil || !strings.Contains(err.Error(), "changed since planning") {
		t.Fatalf("expected stale-input rejection, got %v", err)
	}
}

func TestPlatformPrepareRejectsInvalidOrInconsistentResolution(t *testing.T) {
	for _, test := range []struct{ name, old, replacement, want string }{
		{"downgrade", "tag: v0.83.2", "tag: v0.90.0", "refusing downgrade"},
		{"no consumers", fixtureBundle, "ghcr.io/example/other-bundle", "no HPC"},
		{"overlap", "- path: unrelated", "- path: access/nested", "overlapping"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeDiscoveredFixture(t, root)
			file := "vendir.yml"
			if test.name == "downgrade" {
				file = "vendir.lock.yml"
			}
			data, _ := os.ReadFile(filepath.Join(root, file))
			writeFixtureFile(t, root, file, strings.ReplaceAll(string(data), test.old, test.replacement))
			before, _ := snapshotPlatformTree(root)
			runs := 0
			op := PlatformOperation{RepoRoot: root, Run: fixtureVendir(t, &runs)}
			prepared, err := op.Prepare(context.Background(), nil)
			if prepared != nil {
				prepared.Close()
			}
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want %s", err, test.want)
			}
			after, _ := snapshotPlatformTree(root)
			if !reflect.DeepEqual(before, after) {
				t.Fatal("failed plan mutated source")
			}
		})
	}
}

func TestPlatformPrepareRejectsWrongConsumerDigest(t *testing.T) {
	root := t.TempDir()
	writeDiscoveredFixture(t, root)
	runs := 0
	base := fixtureVendir(t, &runs)
	op := PlatformOperation{RepoRoot: root, Run: func(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, []byte, error) {
		out, stderr, err := base(ctx, dir, env, name, args...)
		if runs == 2 && err == nil {
			data, _ := os.ReadFile(filepath.Join(dir, "vendir.lock.yml"))
			writeFixtureFile(t, dir, "vendir.lock.yml", strings.Replace(string(data), fixtureDigest, strings.Repeat("d", 64), 1))
		}
		return out, stderr, err
	}}
	prepared, err := op.Prepare(context.Background(), nil)
	if prepared != nil {
		prepared.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "instead of") {
		t.Fatalf("error = %v", err)
	}
}

func TestPlatformApplyRejectsConfigChangedAfterNoChangePlan(t *testing.T) {
	root := t.TempDir()
	writeDiscoveredFixture(t, root)
	runs := 0
	op := PlatformOperation{RepoRoot: root, Run: fixtureVendir(t, &runs)}
	prepared, err := op.Prepare(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := op.ApplyPrepared(context.Background(), prepared, nil); err != nil {
		t.Fatal(err)
	}
	prepared.Close()
	prepared, err = op.Prepare(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	if !prepared.Plan.Empty() {
		t.Fatalf("second plan changes = %+v", prepared.Plan.Changes)
	}
	data, _ := os.ReadFile(filepath.Join(root, "vendir.yml"))
	writeFixtureFile(t, root, "vendir.yml", string(data)+"# concurrent edit\n")
	_, err = op.ApplyPrepared(context.Background(), prepared, nil)
	if err == nil || !strings.Contains(err.Error(), "changed since planning") {
		t.Fatalf("error = %v", err)
	}
}

func TestPlatformPrepareRejectsNewerSourcePin(t *testing.T) {
	for _, constraint := range []string{"=0.90.0", "0.90.0", "==0.90.0"} {
		t.Run(constraint, func(t *testing.T) {
			root := t.TempDir()
			writeDiscoveredFixture(t, root)
			runs := 0
			data, _ := os.ReadFile(filepath.Join(root, "vendir.yml"))
			writeFixtureFile(t, root, "vendir.yml", strings.Replace(string(data), "=0.83.2", constraint, 1))
			op := PlatformOperation{RepoRoot: root, Run: fixtureVendir(t, &runs)}
			prepared, err := op.Prepare(context.Background(), nil)
			if prepared != nil {
				prepared.Close()
			}
			if err == nil || !strings.Contains(err.Error(), "refusing downgrade") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestPlatformPrepareRejectsUnrelatedLockMutation(t *testing.T) {
	root := t.TempDir()
	writeDiscoveredFixture(t, root)
	runs := 0
	base := fixtureVendir(t, &runs)
	op := PlatformOperation{RepoRoot: root, Run: func(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, []byte, error) {
		out, stderr, err := base(ctx, dir, env, name, args...)
		if runs == 2 && err == nil {
			data, _ := os.ReadFile(filepath.Join(dir, "vendir.lock.yml"))
			writeFixtureFile(t, dir, "vendir.lock.yml", strings.Replace(string(data), "inline: {}", "inline: {changed: true}", 1))
		}
		return out, stderr, err
	}}
	prepared, err := op.Prepare(context.Background(), nil)
	if prepared != nil {
		prepared.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "unrelated lock") {
		t.Fatalf("error = %v", err)
	}
}

func TestPlatformPrepareIncludesAliasedBundleConsumers(t *testing.T) {
	root := t.TempDir()
	writeDiscoveredFixture(t, root)
	runs := 0
	data, _ := os.ReadFile(filepath.Join(root, "vendir.yml"))
	config := strings.Replace(string(data), "imgpkgBundle:", "imgpkgBundle: &hpc", 1)
	config = strings.Replace(config, "imgpkgBundle:\n      image: ghcr.io/sphr2k/homelab-platform-components-bundle:v0.82.0", "imgpkgBundle: *hpc", 1)
	writeFixtureFile(t, root, "vendir.yml", config)
	op := PlatformOperation{RepoRoot: root, Run: fixtureVendir(t, &runs)}
	prepared, err := op.Prepare(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	if len(prepared.Plan.Consumers) != 3 {
		t.Fatalf("consumers = %+v", prepared.Plan.Consumers)
	}
	got, err := os.ReadFile(filepath.Join(prepared.workspace, "vendor/runtime/main/resolved.txt"))
	if err != nil || string(got) != "v0.84.5" {
		t.Fatalf("aliased consumer omitted: %q %v", got, err)
	}
}
