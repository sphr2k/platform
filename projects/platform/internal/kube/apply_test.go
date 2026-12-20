package kube

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestDecodeUnstructuredSkipsEmptyDocs(t *testing.T) {
	docs, err := decodeUnstructured([]byte(`
---
apiVersion: v1
kind: Namespace
metadata:
  name: external-secrets
---
# comment only
---
apiVersion: v1
kind: Secret
metadata:
  name: token
  namespace: external-secrets
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 2 || docs[0].GetKind() != "Namespace" || docs[1].GetName() != "token" {
		t.Fatalf("%#v", docs)
	}
}

func TestWellKnownResources(t *testing.T) {
	gvr, namespaced, ok := wellKnown("application")
	if !ok || !namespaced || gvr.Group != "argoproj.io" {
		t.Fatalf("%v namespaced=%v ok=%v", gvr, namespaced, ok)
	}
	gvr, namespaced, ok = wellKnown("namespace")
	if !ok || namespaced || gvr.Resource != "namespaces" {
		t.Fatalf("%v namespaced=%v ok=%v", gvr, namespaced, ok)
	}
	if _, _, ok := wellKnown("nope"); ok {
		t.Fatal("unknown resource must fail")
	}
}

func TestConditionStatus(t *testing.T) {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"status": map[string]any{
			"conditions": []any{
				map[string]any{"type": "Established", "status": "True"},
			},
		},
	}}
	if conditionStatus(obj, "Established") != "True" {
		t.Fatal(conditionStatus(obj, "Established"))
	}
}

func TestDeploymentComplete(t *testing.T) {
	replicas := int32(1)
	d := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Generation: 2},
		Spec:       appsv1.DeploymentSpec{Replicas: &replicas},
		Status: appsv1.DeploymentStatus{
			ObservedGeneration: 2,
			UpdatedReplicas:    1,
			ReadyReplicas:      1,
			AvailableReplicas:  1,
		},
	}
	if !deploymentComplete(d) {
		t.Fatal("expected complete")
	}
	d.Status.ReadyReplicas = 0
	if deploymentComplete(d) {
		t.Fatal("expected incomplete")
	}
}
