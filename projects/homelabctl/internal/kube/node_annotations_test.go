package kube

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestEnsureNodeAnnotationsMergesAndIsIdempotent(t *testing.T) {
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{
		Name:        "worker-1",
		Annotations: map[string]string{"existing.example/keep": "value"},
	}}
	fakeClient := fake.NewSimpleClientset(node)
	client := New(fakeClient)
	desired := map[string]string{"network.cilium.io/ipv6-pod-cidr": "fd42:244:1::/96"}

	if err := client.EnsureNodeAnnotations(context.Background(), node.Name, desired); err != nil {
		t.Fatalf("EnsureNodeAnnotations() error = %v", err)
	}
	got, err := client.GetNode(context.Background(), node.Name)
	if err != nil {
		t.Fatalf("GetNode() error = %v", err)
	}
	if got.Annotations["network.cilium.io/ipv6-pod-cidr"] != desired["network.cilium.io/ipv6-pod-cidr"] || got.Annotations["existing.example/keep"] != "value" {
		t.Fatalf("annotations = %#v", got.Annotations)
	}
	actionCount := len(fakeClient.Actions())
	if err := client.EnsureNodeAnnotations(context.Background(), node.Name, desired); err != nil {
		t.Fatalf("idempotent EnsureNodeAnnotations() error = %v", err)
	}
	for _, action := range fakeClient.Actions()[actionCount:] {
		if action.GetVerb() == "update" {
			t.Fatal("idempotent EnsureNodeAnnotations unexpectedly updated Node")
		}
	}
}
