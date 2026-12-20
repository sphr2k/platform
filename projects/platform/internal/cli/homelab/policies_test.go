package homelab

import (
	"bytes"
	"strings"
	"testing"

	api "github.com/sphr2k/platform/projects/platform/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic/fake"
)

func TestPolicyObservations(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := api.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	meta := metav1.ObjectMeta{Name: "default", Generation: 3}
	client := fake.NewSimpleDynamicClient(scheme, &api.NodeUpdatePolicy{ObjectMeta: meta, Status: api.NodeUpdatePolicyStatus{ObservedGeneration: 2}}, &api.ImageGuardPolicy{ObjectMeta: meta, Spec: api.ImageGuardPolicySpec{Mode: "enforce"}})
	for kind, want := range map[string]string{"updates": "pending generation 3 observed 2", "imageguard": "node enforcement unknown", "operator": "unavailable"} {
		var out bytes.Buffer
		if err := reportPlatform(t.Context(), client, &out, kind); err != nil || !strings.Contains(out.String(), want) {
			t.Fatalf("%s: %v %q", kind, err, out.String())
		}
	}
	for _, a := range client.Actions() {
		if a.GetVerb() != "get" {
			t.Fatalf("unexpected action %s", a.GetVerb())
		}
	}
}
