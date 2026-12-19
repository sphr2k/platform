package visibility

import (
	"reflect"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

func testPolicy() *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumNetworkPolicy",
		"metadata": map[string]any{
			"name":      "sonarr-ingress",
			"namespace": "media",
			"annotations": map[string]any{
				"argocd.argoproj.io/tracking-id": "sonarr:cilium.io/CiliumNetworkPolicy:media/sonarr-ingress",
			},
		},
		"spec": map[string]any{
			"endpointSelector": map[string]any{"matchLabels": map[string]any{
				"io.cilium.k8s.policy.serviceaccount": "sonarr",
			}},
			"ingress": []any{
				map[string]any{
					"fromEndpoints": []any{
						map[string]any{"matchLabels": map[string]any{
							"io.cilium.k8s.policy.serviceaccount": "mediastorage-controller",
							"k8s:io.kubernetes.pod.namespace":     "homelab-system",
						}},
					},
					"toPorts": []any{
						map[string]any{
							"ports": []any{map[string]any{"port": "8088", "protocol": "TCP"}},
						},
					},
				},
			},
		},
	}}
}

func TestParseTarget(t *testing.T) {
	target, err := ParseTarget("media/sonarr")
	if err != nil {
		t.Fatal(err)
	}
	if target.Namespace != "media" || target.Workload != "sonarr" || target.PolicyName() != "sonarr-ingress" {
		t.Fatalf("unexpected target: %#v", target)
	}
	if _, err := ParseTarget("sonarr"); err == nil {
		t.Fatal("expected invalid target to fail")
	}
}

func TestOwningApplicationUsesTrackingMetadata(t *testing.T) {
	app, err := OwningApplication(testPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if app != "sonarr" {
		t.Fatalf("want sonarr, got %q", app)
	}

	policy := testPolicy()
	policy.SetAnnotations(nil)
	policy.SetLabels(map[string]string{"argocd.argoproj.io/instance": "media-app"})
	app, err = OwningApplication(policy)
	if err != nil {
		t.Fatal(err)
	}
	if app != "media-app" {
		t.Fatalf("want media-app, got %q", app)
	}

	policy.SetLabels(nil)
	if _, err := OwningApplication(policy); err == nil {
		t.Fatal("expected untracked policy to be refused")
	}
}

func TestAddHTTPVisibilityPreservesAllowSet(t *testing.T) {
	before := testPolicy()
	beforeIngress, _, _ := unstructured.NestedSlice(before.Object, "spec", "ingress")
	beforeSelector, _, _ := unstructured.NestedMap(before.Object, "spec", "endpointSelector")

	result, err := AddHTTPVisibility(before, 8088)
	if err != nil {
		t.Fatal(err)
	}
	if result.AlreadyObservable {
		t.Fatal("unexpected already-observable result")
	}
	afterIngress, _, _ := unstructured.NestedSlice(result.Policy.Object, "spec", "ingress")
	afterSelector, _, _ := unstructured.NestedMap(result.Policy.Object, "spec", "endpointSelector")

	beforeRule := beforeIngress[0].(map[string]any)
	afterRule := afterIngress[0].(map[string]any)
	if !reflect.DeepEqual(beforeRule["fromEndpoints"], afterRule["fromEndpoints"]) {
		t.Fatalf("caller set changed: before=%#v after=%#v", beforeRule["fromEndpoints"], afterRule["fromEndpoints"])
	}
	if !reflect.DeepEqual(beforeSelector, afterSelector) {
		t.Fatalf("endpoint selector changed: before=%#v after=%#v", beforeSelector, afterSelector)
	}

	toPort := afterRule["toPorts"].([]any)[0].(map[string]any)
	wantRules := map[string]any{"http": []any{map[string]any{}}}
	if !reflect.DeepEqual(toPort["rules"], wantRules) {
		t.Fatalf("unexpected rules: %#v", toPort["rules"])
	}

	originalIngress, _, _ := unstructured.NestedSlice(before.Object, "spec", "ingress")
	originalToPort := originalIngress[0].(map[string]any)["toPorts"].([]any)[0].(map[string]any)
	if _, mutated := originalToPort["rules"]; mutated {
		t.Fatal("input object was mutated")
	}
}

func TestAddHTTPVisibilityNoopsWhenAlreadyHTTP(t *testing.T) {
	policy := testPolicy()
	ingress, _, _ := unstructured.NestedSlice(policy.Object, "spec", "ingress")
	toPort := ingress[0].(map[string]any)["toPorts"].([]any)[0].(map[string]any)
	toPort["rules"] = map[string]any{"http": []any{map[string]any{}}}
	_ = unstructured.SetNestedSlice(policy.Object, ingress, "spec", "ingress")

	result, err := AddHTTPVisibility(policy, 8088)
	if err != nil {
		t.Fatal(err)
	}
	if !result.AlreadyObservable {
		t.Fatal("expected already-observable result")
	}
}

func TestAddHTTPVisibilityRefusesUnsafeShapes(t *testing.T) {
	t.Run("missing port", func(t *testing.T) {
		if _, err := AddHTTPVisibility(testPolicy(), 9999); err == nil {
			t.Fatal("expected missing port to fail")
		}
	})

	t.Run("ambiguous port", func(t *testing.T) {
		policy := testPolicy()
		ingress, _, _ := unstructured.NestedSlice(policy.Object, "spec", "ingress")
		ingress = append(ingress, runtime.DeepCopyJSONValue(ingress[0]))
		_ = unstructured.SetNestedSlice(policy.Object, ingress, "spec", "ingress")
		if _, err := AddHTTPVisibility(policy, 8088); err == nil {
			t.Fatal("expected ambiguous port to fail")
		}
	})

	t.Run("non-http l7", func(t *testing.T) {
		policy := testPolicy()
		ingress, _, _ := unstructured.NestedSlice(policy.Object, "spec", "ingress")
		toPort := ingress[0].(map[string]any)["toPorts"].([]any)[0].(map[string]any)
		toPort["rules"] = map[string]any{"kafka": []any{map[string]any{}}}
		_ = unstructured.SetNestedSlice(policy.Object, ingress, "spec", "ingress")
		if _, err := AddHTTPVisibility(policy, 8088); err == nil {
			t.Fatal("expected non-HTTP L7 rule to fail")
		}
	})

	t.Run("port shares rule with another port", func(t *testing.T) {
		policy := testPolicy()
		ingress, _, _ := unstructured.NestedSlice(policy.Object, "spec", "ingress")
		toPort := ingress[0].(map[string]any)["toPorts"].([]any)[0].(map[string]any)
		toPort["ports"] = []any{
			map[string]any{"port": "8088", "protocol": "TCP"},
			map[string]any{"port": "8181", "protocol": "TCP"},
		}
		_ = unstructured.SetNestedSlice(policy.Object, ingress, "spec", "ingress")
		if _, err := AddHTTPVisibility(policy, 8088); err == nil {
			t.Fatal("expected shared toPorts rule to be refused")
		}
	})
}
