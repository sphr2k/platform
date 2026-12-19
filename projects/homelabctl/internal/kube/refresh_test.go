package kube

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
)

func TestRefreshArgoResourcesUsesNormalRefreshAnnotations(t *testing.T) {
	app := argoTestResource("Application", "demo", map[string]string{"keep": "me"})
	appSet := argoTestResource("ApplicationSet", "apps", nil)
	client := &Client{dynamic: dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), app, appSet)}

	if err := client.RefreshApplication(context.Background(), "argocd", "demo"); err != nil {
		t.Fatal(err)
	}
	if err := client.RefreshApplicationSet(context.Background(), "argocd", "apps"); err != nil {
		t.Fatal(err)
	}

	appGVR := schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "applications"}
	updatedApp, err := client.dynamic.Resource(appGVR).Namespace("argocd").Get(context.Background(), "demo", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	annotations := updatedApp.GetAnnotations()
	if annotations["argocd.argoproj.io/refresh"] != "normal" || annotations["keep"] != "me" {
		t.Fatalf("Application annotations = %#v, want normal refresh and preserved annotation", annotations)
	}

	appSetGVR := schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "applicationsets"}
	updatedAppSet, err := client.dynamic.Resource(appSetGVR).Namespace("argocd").Get(context.Background(), "apps", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := updatedAppSet.GetAnnotations()["argocd.argoproj.io/application-set-refresh"]; got != "true" {
		t.Fatalf("ApplicationSet refresh annotation = %q, want true", got)
	}
}

func argoTestResource(kind, name string, annotations map[string]string) *unstructured.Unstructured {
	resource := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       kind,
		"metadata": map[string]any{
			"name":      name,
			"namespace": "argocd",
		},
	}}
	resource.SetAnnotations(annotations)
	return resource
}
