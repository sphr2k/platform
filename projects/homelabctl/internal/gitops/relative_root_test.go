package gitops

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderRelativeRootKeepsWorkspaceAndBarrierLinksReadable(t *testing.T) {
	for _, root := range []string{".", "../repository"} {
		t.Run(root, func(t *testing.T) {
			base := t.TempDir()
			repository := filepath.Join(base, "repository")
			for path, data := range map[string]string{
				".kluctl.yaml": "targets: []\n", "deployment.yaml": "deployments: []\n", "platform.yaml": "targets: {}\n",
				"kluctl/deployment.yaml": "deployments: []\n", ".git/HEAD": "ref: refs/heads/main\n",
				"charts/demo/Chart.yaml": "name: demo\n", "vendor/input/resource.yaml": "kind: ConfigMap\n",
			} {
				full := filepath.Join(repository, path)
				if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cwd := repository
			if root != "." {
				cwd = filepath.Join(base, "caller")
				if err := os.Mkdir(cwd, 0700); err != nil {
					t.Fatal(err)
				}
			}
			t.Chdir(cwd)
			marker := filepath.Join(base, "checked")
			t.Setenv("ROOT_PROBE_MARKER", marker)
			compiler := filepath.Join(base, "kluctl")
			script := `#!/bin/sh
set -eu
cat .git/HEAD charts/demo/Chart.yaml vendor/input/resource.yaml >/dev/null
while [ "$1" != "--render-output-dir" ]; do shift; done
shift
cat "$1/0/charts/demo/Chart.yaml" "$1/0/vendor/input/resource.yaml" >/dev/null
printf checked > "$ROOT_PROBE_MARKER"
exit 42
`
			if err := os.WriteFile(compiler, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			_, err := (Renderer{RepoRoot: root, Kluctl: compiler}).Render(context.Background(), RenderOptions{Target: "oke", Output: filepath.Join(base, "output"), GitOpsRepo: "https://example.invalid/gitops", KubernetesVersion: "1.37.0"})
			if err == nil || !strings.Contains(err.Error(), "exit status 42") {
				t.Fatalf("compiler did not reach readable-input checkpoint: %v", err)
			}
			if _, err := os.Stat(marker); err != nil {
				t.Fatalf("relative-root render inputs were not readable: %v", err)
			}
		})
	}
}
