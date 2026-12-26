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
	for _, kind := range []string{"ImageGuardPolicy", "ImageGuardPolicyList", "NodeConfigPolicy", "NodeConfigPolicyList"} {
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
}
