package update

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlatformBundleRefReadsPinnedBundle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vendir.lock.yml")
	content := `directories:
  - path: vendor/manifests/homelab-platform-components
    contents:
      - path: source
        imgpkgBundle:
          tag: v1.2.3
          image: ghcr.io/sphr2k/homelab-platform-components-bundle@sha256:abcdef1234567890
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := PlatformBundleRef(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != "v1.2.3 (abcdef123456)" {
		t.Fatalf("bundle ref = %q", got)
	}
}

func TestPlatformApplyRefusesSourceChangedSincePlanning(t *testing.T) {
	root := t.TempDir()
	writeDiscoveredFixture(t, root)
	runs := 0
	operation := PlatformOperation{RepoRoot: root, Run: fixtureVendir(t, &runs)}
	prepared, err := operation.Prepare(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	if err := os.WriteFile(filepath.Join(root, "vendir.lock.yml"), []byte("changed-after-plan\n"), 0644); err != nil {
		t.Fatal(err)
	}
	_, err = operation.ApplyPrepared(context.Background(), prepared, nil)
	if err == nil || !strings.Contains(err.Error(), "changed since planning") {
		t.Fatalf("apply error = %v", err)
	}
}

func TestPlatformBundleRefReportsDivergenceWithoutKnownPaths(t *testing.T) {
	root := t.TempDir()
	writeDiscoveredFixture(t, root)
	got, err := PlatformBundleRef(filepath.Join(root, "vendir.lock.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if got != "mixed: v0.82.0 (bbbbbbbbbbbb), v0.83.2 (cccccccccccc), v0.84.5 (aaaaaaaaaaaa)" {
		t.Fatalf("bundle summary = %q", got)
	}
}
