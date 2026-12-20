package host

import (
	"errors"
	"strings"
	"testing"
)

func TestSeedRoot(t *testing.T) {
	target := SeedTarget{Revision: "k3s", Repository: "https://github.com/example/gitops.git"}
	root := `kind: Application
metadata: {name: homelab-root, namespace: argocd}
spec:
  source: {repoURL: https://github.com/example/gitops.git, targetRevision: k3s, path: rendered/platform/argocd-apps}
`
	if !validRoot([]byte(root), target) {
		t.Fatal("valid root rejected")
	}
	for _, bad := range []string{root + "---\nkind: Secret\n", strings.Replace(root, "k3s", "main", 1), strings.Replace(root, "example", "other", 1), strings.Replace(root, "argocd-apps", "unrelated", 1)} {
		if validRoot([]byte(bad), target) {
			t.Fatal("unexpected root accepted")
		}
	}
	if _, err := published(t.Context(), "missing", "main", target); err == nil {
		t.Fatal("mutable ref accepted")
	}
}

func TestInstallSeeds(t *testing.T) {
	target := SeedTarget{Repository: "https://github.com/example/gitops.git"}
	data := []byte(`{"url":"https://github.com/example/gitops.git","type":"git","githubAppID":"1","githubAppInstallationID":"2","githubAppPrivateKey":"private-test-key"}`)
	s := seeds{cni: []byte("cni"), namespace: []byte("ns"), crds: []byte("crds"), argo: []byte("argo"), root: []byte("root")}
	for _, existing := range []bool{false, true} {
		var writes []string
		run := func(cmd string, b []byte) (string, error) {
			if strings.Contains(cmd, "private-test-key") || strings.Contains(cmd, "--force") {
				t.Fatal("unsafe command")
			}
			if strings.Contains(cmd, "get secret") && existing {
				return "secret/" + strings.Fields(cmd)[6], nil
			}
			if strings.Contains(string(b), "private-test-key") {
				writes = append(writes, "repo")
			} else if strings.Contains(string(b), "argocd-redis") {
				writes = append(writes, "redis")
			} else if b != nil {
				writes = append(writes, string(b))
			}
			return "", nil
		}
		if err := installSeeds(run, s, target, data); err != nil {
			t.Fatal(err)
		}
		want := "cni ns crds redis repo argo root"
		if existing {
			want = "cni ns crds argo root"
		}
		if strings.Join(writes, " ") != want {
			t.Fatal(writes)
		}
	}
	calls := 0
	fail := func(string, []byte) (string, error) { calls++; return "", errors.New("private-test-key") }
	if err := installSeeds(fail, s, target, []byte("{}")); err == nil || calls != 0 {
		t.Fatal("invalid credentials caused changes")
	}
	if err := installSeeds(fail, s, target, data); err == nil || strings.Contains(err.Error(), "private-test-key") || calls != 1 {
		t.Fatal("propagated data or continued after failure")
	}
}
