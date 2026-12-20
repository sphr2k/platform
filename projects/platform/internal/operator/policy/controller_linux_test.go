package policy

import (
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"testing"
)

func TestPolicyLoss(t *testing.T) {
	for _, kind := range []string{Images, Updates} {
		fields := map[string]any{"mode": "audit", "templates": map[string]any{}, "signers": map[string]any{}}
		if kind == Updates {
			fields = map[string]any{"enabled": true, "maxUnavailable": int64(1), "kairos": "4.7", "kubernetes": "1.34", "maintenanceWindow": map[string]any{"timezone": "Europe/Berlin", "controlPlane": "03:00", "worker": "04:00"}}
		}
		obj := &unstructured.Unstructured{Object: map[string]any{"spec": fields}}
		obj.SetName("default")
		obj.SetGeneration(2)
		obj.SetUID("first")
		good, err := snapshot(kind, obj)
		if err != nil || good.Digest == "" {
			t.Fatal(kind, err)
		}
		fields["unknown"] = true
		for _, input := range []*unstructured.Unstructured{obj, nil} {
			bad, problem := snapshot(kind, input)
			state := transition(kind, good, bad, problem)
			if state.Problem == "" || (state.Digest == good.Digest) != (kind == Images) {
				t.Fatal(kind, state)
			}
		}
		delete(fields, "unknown")
		if kind == Updates {
			fields["maxUnavailable"] = int64(2)
			if _, err := snapshot(kind, obj); err == nil {
				t.Fatal("parallel maintenance")
			}
		}
	}
}
