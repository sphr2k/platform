package policy

import (
	"context"
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic/fake"

	api "github.com/sphr2k/platform/projects/platform/api/v1alpha1"
	"github.com/sphr2k/platform/projects/platform/internal/operator/resources"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

func TestReportReplacesOnlyItsNode(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := api.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	meta := metav1.ObjectMeta{Name: "default"}
	client := fake.NewSimpleDynamicClient(scheme,
		&api.ImageGuardPolicy{TypeMeta: metav1.TypeMeta{APIVersion: api.GroupVersion.String(), Kind: "ImageGuardPolicy"}, ObjectMeta: meta},
		&api.NodeUpdatePolicy{TypeMeta: metav1.TypeMeta{APIVersion: api.GroupVersion.String(), Kind: "NodeUpdatePolicy"}, ObjectMeta: meta})
	host, failure := protocol.Status{Version: "v1", Mode: "audit", Connected: true, Failure: "old"}, error(nil)
	report := func(node string) {
		t.Helper()
		c := &Report{Node: node, Version: "v2", Client: client, Observe: func(context.Context) (protocol.Status, error) { return host, failure }}
		if err := c.report(t.Context(), resources.BootSpec{NodeUID: node, K3sVersion: "k3s"}, ""); err != nil {
			t.Fatal(err)
		}
	}
	get := func(kind string, into any) {
		t.Helper()
		obj, err := client.Resource(api.GroupVersion.WithResource(kind)).Get(t.Context(), "default", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, into); err != nil {
			t.Fatal(err)
		}
	}
	report("a")
	report("b")
	host, failure = protocol.Status{}, errors.New("down")
	report("b")

	var images api.ImageGuardPolicy
	get(Images, &images)
	a, b := images.Status.Nodes["a"], images.Status.Nodes["b"]
	if !a.Connected || a.LastFailure != "old" || a.Problem != "" || b.Connected || b.LastFailure != "" || b.Problem != "agent unreachable: down" {
		t.Fatalf("%+v", images.Status)
	}
	var updates api.NodeUpdatePolicy
	get(Updates, &updates)
	if n := updates.Status.Nodes; n["a"].AgentVersion != "v1" || n["a"].OperatorVersion != "v2" || n["b"].AgentVersion != "" || n["b"].UID != "b" {
		t.Fatalf("%+v", updates.Status)
	}
}
