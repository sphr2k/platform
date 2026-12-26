package v1alpha1

import (
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
)

func TestPolicyScheme(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"ImageGuardPolicy", "ImageGuardPolicyList", "NodeUpdatePolicy", "NodeUpdatePolicyList", "NodeConfigPolicy", "NodeConfigPolicyList"} {
		gvk := GroupVersion.WithKind(kind)
		if _, err := scheme.New(gvk); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIndependentSnapshots(t *testing.T) {
	guard := &ImageGuardPolicy{Spec: ImageGuardPolicySpec{Signers: map[string]Signer{"example": {Images: []string{"example.org/image"}}}}}
	guard.DeepCopy().Spec.Signers["example"].Images[0] = "changed"
	if guard.Spec.Signers["example"].Images[0] != "example.org/image" {
		t.Fatal("shared image slice")
	}
	policy := &NodeUpdatePolicy{Status: NodeUpdatePolicyStatus{Active: &UpdateGrant{Sequence: 1}, Nodes: map[string]NodeObservation{"a": {UID: "uid"}}}}
	snapshot := policy.DeepCopy()
	snapshot.Status.Active.Sequence++
	delete(snapshot.Status.Nodes, "a")
	if policy.Status.Active.Sequence != 1 || policy.Status.Nodes["a"].UID != "uid" {
		t.Fatal("shared update state")
	}
}
