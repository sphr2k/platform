package visibility

import (
	"context"
	"testing"
	"time"

	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

func TestKubernetesRuntimeSuspendsAndResumesAutosync(t *testing.T) {
	app := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1", "kind": "Application",
		"metadata": map[string]any{"name": "sonarr", "namespace": "argocd", "annotations": map[string]any{"keep": "yes"}},
		"spec":     map[string]any{"syncPolicy": map[string]any{"automated": map[string]any{"enabled": true, "prune": true, "selfHeal": true}}},
	}}
	dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), app)
	client := kube.NewWithClients(kubefake.NewSimpleClientset(), dyn)
	adapter := &KubernetesRuntime{Client: client, Actor: "test-user"}
	expires := time.Date(2026, 9, 23, 13, 0, 0, 0, time.UTC)

	if err := adapter.SuspendApplication(context.Background(), "sonarr", expires, "test-user", "test session"); err != nil {
		t.Fatal(err)
	}
	suspended, err := adapter.ApplicationSuspended(context.Background(), "sonarr")
	if err != nil || !suspended {
		t.Fatalf("suspended=%t err=%v", suspended, err)
	}
	updated, err := dyn.Resource(applicationGVR).Namespace("argocd").Get(context.Background(), "sonarr", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got, _, _ := unstructured.NestedBool(updated.Object, "spec", "syncPolicy", "automated", "enabled"); got {
		t.Fatal("autosync remained enabled")
	}
	if got := updated.GetAnnotations()[resumeUntilAnnotation]; got != expires.Format(time.RFC3339) {
		t.Fatalf("deadline=%q", got)
	}
	if updated.GetAnnotations()["keep"] != "yes" {
		t.Fatal("unrelated Application annotation was lost")
	}

	if err := adapter.ResumeApplication(context.Background(), "sonarr"); err != nil {
		t.Fatal(err)
	}
	updated, err = dyn.Resource(applicationGVR).Namespace("argocd").Get(context.Background(), "sonarr", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	automated, _, _ := unstructured.NestedMap(updated.Object, "spec", "syncPolicy", "automated")
	if automated["enabled"] != true || automated["prune"] != true || automated["selfHeal"] != true {
		t.Fatalf("unexpected autosync state: %#v", automated)
	}
	if _, found := updated.GetAnnotations()[resumeUntilAnnotation]; found {
		t.Fatal("suspension deadline was not removed")
	}
}

func TestKubernetesRuntimeRefusesUnexpectedAutosyncState(t *testing.T) {
	app := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1", "kind": "Application",
		"metadata": map[string]any{"name": "sonarr", "namespace": "argocd"},
		"spec":     map[string]any{"syncPolicy": map[string]any{"automated": map[string]any{"enabled": false, "prune": true, "selfHeal": true}}},
	}}
	dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), app)
	adapter := &KubernetesRuntime{Client: kube.NewWithClients(kubefake.NewSimpleClientset(), dyn)}
	err := adapter.SuspendApplication(context.Background(), "sonarr", time.Now().Add(time.Minute), "jan", "test")
	if err == nil {
		t.Fatal("expected already-suspended Application to be refused")
	}
}

func TestCiliumEndpointPortModeUsesAllocatedProxyPort(t *testing.T) {
	endpoint := ciliumEndpoint{}
	endpoint.Status.Policy.ProxyStatistics = []struct {
		Location           string `json:"location"`
		Port               int    `json:"port"`
		Protocol           string `json:"protocol"`
		AllocatedProxyPort int    `json:"allocated-proxy-port"`
	}{{Location: "ingress", Port: 8088, Protocol: "http", AllocatedProxyPort: 19153}}
	if !endpointHasPortMode(&endpoint, 8088, true) {
		t.Fatal("expected realized HTTP redirect to match")
	}
	if endpointHasPortMode(&endpoint, 8088, false) {
		t.Fatal("expected HTTP redirect to distinguish TCP-only mode")
	}
	if endpointHasPortMode(&endpoint, 8989, true) {
		t.Fatal("redirect check must match the selected port")
	}
	endpoint.Status.Policy.ProxyStatistics[0].AllocatedProxyPort = 0
	if !endpointHasPortMode(&endpoint, 8088, false) {
		t.Fatal("historical counters without an allocated proxy port must count as TCP-only")
	}
}

func TestCiliumEndpointMatchesPolicySelector(t *testing.T) {
	endpoint := &ciliumEndpoint{}
	endpoint.Status.Identity.Labels = []string{
		"k8s:io.kubernetes.pod.namespace=media",
		"k8s:io.cilium.k8s.policy.serviceaccount=sonarr",
		"k8s:app.kubernetes.io/name=sonarr",
	}
	selector := map[string]any{"matchLabels": map[string]any{
		"io.cilium.k8s.policy.serviceaccount": "sonarr",
		"app.kubernetes.io/name":              "sonarr",
	}}
	if !endpointMatchesSelector(endpoint, selector, "media") {
		t.Fatal("expected endpoint identity to match policy selector")
	}
	if endpointMatchesSelector(endpoint, selector, "other") {
		t.Fatal("endpoint in another namespace must not match")
	}
}

func TestCiliumSelectorMatchesServiceAccountAndNamespace(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "media", Labels: map[string]string{"app": "sonarr"}}, Spec: corev1.PodSpec{ServiceAccountName: "sonarr"}}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "media", Labels: map[string]string{"team": "media"}}}
	selector := map[string]any{
		"matchLabels":      map[string]any{"io.cilium.k8s.policy.serviceaccount": "sonarr", "k8s:io.kubernetes.pod.namespace": "media", "app": "sonarr", "k8s:io.cilium.k8s.namespace.labels.team": "media"},
		"matchExpressions": []any{map[string]any{"key": "app", "operator": "In", "values": []any{"sonarr", "sonarr-test"}}},
	}
	if !matchesCiliumSelector(selector, pod, ns) {
		t.Fatal("expected Cilium selector to match service account, pod and namespace labels")
	}
	pod.Spec.ServiceAccountName = "other"
	if matchesCiliumSelector(selector, pod, ns) {
		t.Fatal("mismatched service account must not match")
	}
}
