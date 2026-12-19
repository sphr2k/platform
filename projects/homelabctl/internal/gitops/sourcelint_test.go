package gitops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeLintFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestLintSourceYAMLKeysAcceptsCleanTree(t *testing.T) {
	t.Parallel()
	root := writeLintFixture(t, map[string]string{
		"kluctl/platform/40-example/deployment.yaml":              "deployments:\n  - path: 20-workload\n",
		"kluctl/platform/40-example/20-workload/helm-values.yaml": "profile: ambient\nportLevelMtls:\n  \"8989\":\n    mode: STRICT\nreplicas: 1\nenabled: true\n",
		"kluctl/apps/10-example/20-workload/patch.jinja.yaml":     "{% if True %}\nkind: ConfigMap\n{% endif %}\n",
		"other/notes.txt": "8080: not yaml, not scanned\n",
		"kluctl/platform/40-example/20-workload/jinja-values.yaml": "global:\n  clusterLabel: {{ target.name }}\n",
	})
	if err := lintSourceYAMLKeys(root); err != nil {
		t.Fatalf("expected clean tree, got: %v", err)
	}
}

func TestLintSourceYAMLKeysRejectsNumericKeys(t *testing.T) {
	t.Parallel()
	root := writeLintFixture(t, map[string]string{
		"kluctl/apps/10-sonarr/30-policies/sonarr-strict.yaml": "spec:\n  portLevelMtls:\n    8989:\n      mode: STRICT\n    1.5:\n      mode: OFF\n    true:\n      mode: OFF\n",
	})
	err := lintSourceYAMLKeys(root)
	if err == nil {
		t.Fatal("expected an error for numeric mapping keys, got nil")
	}
	msg := err.Error()
	if !strings.Contains(msg, "sonarr-strict.yaml:3") {
		t.Errorf("expected file and line in error, got: %v", err)
	}
	if !strings.Contains(msg, "sonarr-strict.yaml:5") {
		t.Errorf("expected second violation in error, got: %v", err)
	}
	if !strings.Contains(msg, "quote them") {
		t.Errorf("expected fix hint in error, got: %v", err)
	}
}

func TestLintSourceYAMLKeysMissingTree(t *testing.T) {
	t.Parallel()
	if err := lintSourceYAMLKeys(t.TempDir()); err != nil {
		t.Fatalf("expected nil without a kluctl tree, got: %v", err)
	}
}
