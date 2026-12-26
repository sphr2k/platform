package policy

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestPolicyLossKeepsTheLastValidOne(t *testing.T) {
	fields := map[string]any{"mode": "audit", "templates": map[string]any{}, "signers": map[string]any{}}
	obj := &unstructured.Unstructured{Object: map[string]any{"spec": fields}}
	obj.SetName("default")
	obj.SetGeneration(2)
	obj.SetUID("first")
	good, err := snapshot(Images, obj)
	if err != nil || good.Digest == "" {
		t.Fatal(err)
	}
	fields["unknown"] = true
	for _, input := range []*unstructured.Unstructured{obj, nil} {
		bad, problem := snapshot(Images, input)
		if state := transition(Images, good, bad, problem); state.Problem == "" || state.Digest != good.Digest {
			t.Fatal(state)
		}
	}
}
