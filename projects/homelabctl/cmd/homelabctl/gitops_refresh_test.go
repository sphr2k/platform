package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/sphr2k/platform/projects/homelabctl/internal/gitops"
	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
)

func TestArgoRefreshRunsApplicationSetsBeforeApplications(t *testing.T) {
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"apiVersion":"argoproj.io/v1alpha1","kind":"Application","metadata":{"name":"result","namespace":"argocd"}}`)
	}))
	defer server.Close()

	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig.yaml")
	content := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: test
clusters:
- name: test
  cluster:
    server: %s
contexts:
- name: test
  context:
    cluster: test
    user: test
users:
- name: test
  user:
    token: test
`, server.URL)
	if err := os.WriteFile(kubeconfig, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := kube.NewFromKubeconfig(kubeconfig)
	if err != nil {
		t.Fatal(err)
	}

	refresh := argoRefresh{client: client, targets: gitops.ArgoRefreshTargets{
		Applications:    []string{"existing"},
		ApplicationSets: []string{"apps"},
	}}
	if err := refresh.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"PATCH /apis/argoproj.io/v1alpha1/namespaces/argocd/applicationsets/apps",
		"PATCH /apis/argoproj.io/v1alpha1/namespaces/argocd/applications/existing",
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("refresh requests = %v, want %v", calls, want)
	}
}
