package nodeconfig

import (
	"context"
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic/fake"

	api "github.com/sphr2k/platform/projects/platform/api/v1alpha1"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

func policy(name, role string, paths ...string) *api.NodeConfigPolicy {
	p := &api.NodeConfigPolicy{
		TypeMeta:   metav1.TypeMeta{APIVersion: api.GroupVersion.String(), Kind: "NodeConfigPolicy"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Generation: 7},
	}
	if role != "" {
		p.Spec.NodeSelector = map[string]string{"role": role}
	}
	for _, path := range paths {
		p.Spec.Files = append(p.Spec.Files, api.NodeConfigFile{Path: path, Content: name})
	}
	return p
}

func TestReconcile(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := api.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	other := policy("other", "server", "/run/c")
	other.Status.Nodes = map[string]api.NodeConfigNode{"worker": {State: "Applied"}, "pi": {State: "Applied"}}
	client := fake.NewSimpleDynamicClient(scheme, policy("base", "", "/run/a"), policy("extra", "worker", "/run/a", "/run/b"), other)

	var sent []protocol.NodeConfigFile
	var failures []protocol.NodeConfigFailure
	var applyErr error
	c := &Controller{Node: "worker", Client: client, Apply: func(_ context.Context, files []protocol.NodeConfigFile) ([]protocol.NodeConfigFailure, error) {
		sent = files
		return failures, applyErr
	}}
	round := func() map[string]map[string]api.NodeConfigNode {
		t.Helper()
		list := func() []api.NodeConfigPolicy {
			got, err := client.Resource(resource).List(t.Context(), metav1.ListOptions{})
			if err != nil {
				t.Fatal(err)
			}
			objects := make([]any, len(got.Items))
			for i := range got.Items {
				objects[i] = &got.Items[i]
			}
			policies, err := decode(objects)
			if err != nil {
				t.Fatal(err)
			}
			return policies
		}
		if err := c.reconcile(t.Context(), list(), map[string]string{"role": "worker"}); err != nil {
			t.Fatal(err)
		}
		status := map[string]map[string]api.NodeConfigNode{}
		for _, p := range list() {
			status[p.Name] = p.Status.Nodes
		}
		return status
	}

	failures = []protocol.NodeConfigFailure{{Path: "/run/b", Message: "broken"}}
	got := round()
	if len(sent) != 2 || sent[0].Content != "base" || sent[1].Path != "/run/b" {
		t.Fatalf("sent %+v", sent)
	}
	if e := got["base"]["worker"]; e != (api.NodeConfigNode{ObservedGeneration: 7, State: "Applied"}) {
		t.Fatalf("base %+v", e)
	}
	if e := got["extra"]["worker"]; e != (api.NodeConfigNode{ObservedGeneration: 7, State: "Failed", Path: "/run/a", Message: "already set by policy base (and 1 more files failed)"}) {
		t.Fatalf("extra %+v", e)
	}
	if n := got["other"]; len(n) != 1 || n["pi"].State != "Applied" {
		t.Fatalf("other %+v", n)
	}

	client.ClearActions()
	round()
	for _, a := range client.Actions() {
		if a.GetVerb() == "patch" {
			t.Fatal("wrote an unchanged status")
		}
	}
	applyErr = errors.New("agent unreachable")
	if e := round()["base"]["worker"]; e.State != "Failed" || e.Message != "agent unreachable" {
		t.Fatalf("base %+v", e)
	}
}
