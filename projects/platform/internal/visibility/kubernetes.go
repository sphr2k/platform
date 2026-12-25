package visibility

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/kube"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
)

const (
	defaultArgoNamespace   = "argocd"
	resumeUntilAnnotation  = "ops.homelab.sphr2k.io/autosync-suspended-until"
	resumeByAnnotation     = "ops.homelab.sphr2k.io/autosync-suspended-by"
	resumeReasonAnnotation = "ops.homelab.sphr2k.io/autosync-suspended-reason"
	visibilityPolicyReason = "bounded-l7-visibility"
	ciliumNamespace        = "kube-system"
)

var cnpGVR = schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}
var applicationGVR = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "applications"}

// KubernetesRuntime adapts the bounded session state machine to Kubernetes,
// Argo CD and the Cilium agent CLI.
type KubernetesRuntime struct {
	Client        *kube.Client
	Kubeconfig    string
	ArgoNamespace string
	Actor         string
	Command       func(context.Context, ...string) ([]byte, error)
}

func (r *KubernetesRuntime) GetPolicy(ctx context.Context, target Target) (*unstructured.Unstructured, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	policy, err := r.Client.Dynamic().Resource(cnpGVR).Namespace(target.Namespace).Get(ctx, target.PolicyName(), metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	return policy, nil
}

func (r *KubernetesRuntime) SuspendApplication(ctx context.Context, name string, expires time.Time, actor, reason string) error {
	if err := r.validate(); err != nil {
		return err
	}
	app, err := r.Client.Dynamic().Resource(applicationGVR).Namespace(r.argoNamespace()).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("get Argo Application %s: %w", name, err)
	}
	automated, found, err := unstructured.NestedMap(app.Object, "spec", "syncPolicy", "automated")
	if err != nil || !found {
		return fmt.Errorf("Argo Application %s has no automated sync policy", name)
	}
	if enabled, has := automated["enabled"]; has && enabled != true {
		return fmt.Errorf("Argo Application %s autosync is already disabled", name)
	}
	if automated["prune"] != true || automated["selfHeal"] != true {
		return fmt.Errorf("Argo Application %s is not in the expected autosync prune/self-heal state", name)
	}
	annotations := app.GetAnnotations()
	if annotations == nil {
		annotations = map[string]string{}
	}
	if annotations[resumeUntilAnnotation] != "" || annotations[resumeByAnnotation] != "" || annotations[resumeReasonAnnotation] != "" {
		return fmt.Errorf("Argo Application %s already has an autosync suspension", name)
	}
	if actor == "" {
		actor = r.Actor
	}
	if actor == "" {
		actor = "platformctl"
	}
	if reason == "" {
		reason = visibilityPolicyReason
	}
	annotations[resumeUntilAnnotation] = expires.UTC().Format(time.RFC3339)
	annotations[resumeByAnnotation] = actor
	annotations[resumeReasonAnnotation] = reason
	app.SetAnnotations(annotations)
	if err := unstructured.SetNestedField(app.Object, false, "spec", "syncPolicy", "automated", "enabled"); err != nil {
		return err
	}
	_, err = r.Client.Dynamic().Resource(applicationGVR).Namespace(r.argoNamespace()).Update(ctx, app, metav1.UpdateOptions{})
	return err
}

func (r *KubernetesRuntime) ApplicationSuspended(ctx context.Context, name string) (bool, error) {
	app, err := r.getApplication(ctx, name)
	if err != nil {
		return false, err
	}
	enabled, found, err := unstructured.NestedFieldNoCopy(app.Object, "spec", "syncPolicy", "automated", "enabled")
	if err != nil {
		return false, err
	}
	if !found || enabled != false {
		return false, nil
	}
	annotations := app.GetAnnotations()
	return annotations[resumeUntilAnnotation] != "" && annotations[resumeByAnnotation] != "" && annotations[resumeReasonAnnotation] != "", nil
}

func (r *KubernetesRuntime) UpdatePolicy(ctx context.Context, policy *unstructured.Unstructured) error {
	if err := r.validate(); err != nil {
		return err
	}
	if policy == nil || policy.GetAPIVersion() != "cilium.io/v2" || policy.GetKind() != "CiliumNetworkPolicy" {
		return fmt.Errorf("refusing update of non-CiliumNetworkPolicy")
	}
	if policy.GetName() == "" || policy.GetNamespace() == "" || policy.GetResourceVersion() == "" {
		return fmt.Errorf("refusing policy update without identity and resourceVersion")
	}
	_, err := r.Client.Dynamic().Resource(cnpGVR).Namespace(policy.GetNamespace()).Update(ctx, policy, metav1.UpdateOptions{})
	return err
}

func (r *KubernetesRuntime) WaitPolicyRealized(ctx context.Context, target Target, port int, httpExpected bool, timeout time.Duration) error {
	if err := r.validate(); err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	policy, err := r.GetPolicy(ctx, target)
	if err != nil {
		return err
	}
	if policyDeclaresHTTP(policy, port) != httpExpected {
		return fmt.Errorf("CNP %s/%s does not declare the expected HTTP=%t rule on port %d", target.Namespace, target.PolicyName(), httpExpected, port)
	}

	pods, err := r.targetPods(ctx, policy, target.Namespace)
	if err != nil {
		return err
	}
	if len(pods) == 0 {
		return fmt.Errorf("CNP %s/%s selects no non-terminating Pods", target.Namespace, target.PolicyName())
	}
	selector, _, err := unstructured.NestedMap(policy.Object, "spec", "endpointSelector")
	if err != nil {
		return fmt.Errorf("read CNP endpoint selector: %w", err)
	}
	expectedByNode := countPodsByNode(pods)
	agents, err := r.Client.Typed().CoreV1().Pods(ciliumNamespace).List(ctx, metav1.ListOptions{LabelSelector: "k8s-app=cilium"})
	if err != nil {
		return fmt.Errorf("list Cilium agents: %w", err)
	}
	agentByNode := make(map[string]string, len(agents.Items))
	for i := range agents.Items {
		p := &agents.Items[i]
		if p.Spec.NodeName != "" && p.Status.Phase == corev1.PodRunning {
			agentByNode[p.Spec.NodeName] = p.Name
		}
	}
	if len(agentByNode) == 0 {
		return fmt.Errorf("no running Cilium agents found")
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var last string
	for {
		allReady := true
		for node, expectedCount := range expectedByNode {
			agent, ok := agentByNode[node]
			if !ok {
				allReady = false
				last = "no Cilium agent on node " + node
				break
			}
			endpoints, err := r.endpoints(ctx, agent)
			if err != nil {
				return err
			}
			var selected []*ciliumEndpoint
			for i := range endpoints {
				if endpointMatchesSelector(&endpoints[i], selector, target.Namespace) {
					selected = append(selected, &endpoints[i])
				}
			}
			if len(selected) < expectedCount {
				allReady = false
				last = fmt.Sprintf("Cilium has %d of %d selected endpoints on node %s", len(selected), expectedCount, node)
				break
			}
			for _, endpoint := range selected {
				if endpoint.Status.State != "ready" {
					allReady = false
					last = fmt.Sprintf("Cilium endpoint %d on %s is not ready", endpoint.ID, node)
					break
				}
				if endpoint.Status.Policy.Realized.PolicyRevision < endpoint.Status.Policy.Spec.PolicyRevision || !endpointHasPortMode(endpoint, port, httpExpected) {
					allReady = false
					last = fmt.Sprintf("Cilium endpoint %d on %s has not realized HTTP=%t on port %d", endpoint.ID, node, httpExpected, port)
					break
				}
				revision := endpoint.Status.Policy.Spec.PolicyRevision
				if revision <= 0 {
					allReady = false
					last = "Cilium endpoint has no desired policy revision"
					break
				}
				if _, err := r.runCilium(ctx, agent, "policy", "wait", strconv.Itoa(revision)); err != nil {
					return fmt.Errorf("wait for Cilium policy revision %d on %s: %w", revision, agent, err)
				}
				verifiedEndpoints, err := r.endpoints(ctx, agent)
				if err != nil {
					return err
				}
				verified := false
				for i := range verifiedEndpoints {
					if verifiedEndpoints[i].ID == endpoint.ID && endpointMatchesSelector(&verifiedEndpoints[i], selector, target.Namespace) &&
						verifiedEndpoints[i].Status.State == "ready" && verifiedEndpoints[i].Status.Policy.Realized.PolicyRevision >= revision &&
						endpointHasPortMode(&verifiedEndpoints[i], port, httpExpected) {
						verified = true
						break
					}
				}
				if !verified {
					allReady = false
					last = fmt.Sprintf("Cilium policy wait returned but endpoint %d on %s has not realized HTTP=%t on port %d", endpoint.ID, node, httpExpected, port)
					break
				}
			}
			if !allReady {
				break
			}
		}
		if allReady {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("Cilium policy realization timed out: %s: %w", last, ctx.Err())
		case <-ticker.C:
			policy, err = r.GetPolicy(ctx, target)
			if err != nil {
				return err
			}
			if policyDeclaresHTTP(policy, port) != httpExpected {
				return fmt.Errorf("CNP %s/%s changed during realization wait", target.Namespace, target.PolicyName())
			}
			pods, err = r.targetPods(ctx, policy, target.Namespace)
			if err != nil {
				return err
			}
			if len(pods) == 0 {
				return fmt.Errorf("CNP %s/%s no longer selects any Pods", target.Namespace, target.PolicyName())
			}
			expectedByNode = countPodsByNode(pods)
		}
	}
}

func (r *KubernetesRuntime) ResumeApplication(ctx context.Context, name string) error {
	if err := r.validate(); err != nil {
		return err
	}
	patch, _ := json.Marshal(map[string]any{
		"metadata": map[string]any{"annotations": map[string]any{
			resumeUntilAnnotation: nil, resumeByAnnotation: nil, resumeReasonAnnotation: nil,
		}},
		"spec": map[string]any{"syncPolicy": map[string]any{"automated": map[string]any{"enabled": true, "prune": true, "selfHeal": true}}},
	})
	_, err := r.Client.Dynamic().Resource(applicationGVR).Namespace(r.argoNamespace()).Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{})
	return err
}

func (r *KubernetesRuntime) WaitApplicationHealthy(ctx context.Context, name string, timeout time.Duration) error {
	if err := r.validate(); err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		app, err := r.getApplication(ctx, name)
		if err == nil {
			syncStatus, _, _ := unstructured.NestedString(app.Object, "status", "sync", "status")
			health, _, _ := unstructured.NestedString(app.Object, "status", "health", "status")
			if syncStatus == "Synced" && health == "Healthy" {
				return nil
			}
		} else if !apierrors.IsNotFound(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("application %s did not return Synced/Healthy: %w", name, ctx.Err())
		case <-ticker.C:
		}
	}
}

func (r *KubernetesRuntime) getApplication(ctx context.Context, name string) (*unstructured.Unstructured, error) {
	return r.Client.Dynamic().Resource(applicationGVR).Namespace(r.argoNamespace()).Get(ctx, name, metav1.GetOptions{})
}

func (r *KubernetesRuntime) argoNamespace() string {
	if r.ArgoNamespace != "" {
		return r.ArgoNamespace
	}
	return defaultArgoNamespace
}

func (r *KubernetesRuntime) validate() error {
	if r == nil || r.Client == nil || r.Client.Dynamic() == nil {
		return fmt.Errorf("Kubernetes visibility client is not configured")
	}
	return nil
}

func (r *KubernetesRuntime) targetPods(ctx context.Context, policy *unstructured.Unstructured, namespace string) ([]corev1.Pod, error) {
	list, err := r.Client.Typed().CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	ns, err := r.Client.Typed().CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	selector, _, err := unstructured.NestedMap(policy.Object, "spec", "endpointSelector")
	if err != nil {
		return nil, fmt.Errorf("read CNP endpoint selector: %w", err)
	}
	matched := make([]corev1.Pod, 0)
	for i := range list.Items {
		pod := list.Items[i]
		if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
			continue
		}
		if matchesCiliumSelector(selector, &pod, ns) {
			matched = append(matched, pod)
		}
	}
	return matched, nil
}

func matchesCiliumSelector(selector map[string]any, pod *corev1.Pod, namespace *corev1.Namespace) bool {
	matchLabels, _, _ := unstructured.NestedStringMap(selector, "matchLabels")
	for key, value := range matchLabels {
		actual, exists := selectedPodLabel(key, pod, namespace)
		if !exists || actual != value {
			return false
		}
	}
	expressions, _, _ := unstructured.NestedSlice(selector, "matchExpressions")
	for _, raw := range expressions {
		expression, ok := raw.(map[string]any)
		if !ok {
			return false
		}
		key, _ := expression["key"].(string)
		operator, _ := expression["operator"].(string)
		actual, exists := selectedPodLabel(key, pod, namespace)
		values := stringSlice(expression["values"])
		contains := false
		for _, value := range values {
			if value == actual {
				contains = true
				break
			}
		}
		switch operator {
		case "In":
			if !exists || !contains {
				return false
			}
		case "NotIn":
			if exists && contains {
				return false
			}
		case "Exists":
			if !exists {
				return false
			}
		case "DoesNotExist":
			if exists {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func selectedPodLabel(key string, pod *corev1.Pod, namespace *corev1.Namespace) (string, bool) {
	key = strings.TrimPrefix(key, "k8s:")
	switch key {
	case "io.kubernetes.pod.namespace":
		return pod.Namespace, true
	case "io.cilium.k8s.policy.serviceaccount":
		return pod.Spec.ServiceAccountName, true
	}
	const nsPrefix = "io.cilium.k8s.namespace.labels."
	if strings.HasPrefix(key, nsPrefix) {
		value, ok := namespace.Labels[strings.TrimPrefix(key, nsPrefix)]
		return value, ok
	}
	value, ok := pod.Labels[key]
	return value, ok
}

func stringSlice(value any) []string {
	raw, _ := value.([]any)
	result := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			result = append(result, s)
		}
	}
	return result
}

type ciliumEndpoint struct {
	ID     int `json:"id"`
	Status struct {
		State    string `json:"state"`
		Identity struct {
			Labels []string `json:"labels"`
		} `json:"identity"`
		Policy struct {
			ProxyStatistics []struct {
				Location           string `json:"location"`
				Port               int    `json:"port"`
				Protocol           string `json:"protocol"`
				AllocatedProxyPort int    `json:"allocated-proxy-port"`
			} `json:"proxy-statistics"`
			Spec struct {
				PolicyRevision int `json:"policy-revision"`
			} `json:"spec"`
			Realized struct {
				PolicyRevision int `json:"policy-revision"`
				L4             struct {
					Ingress []struct {
						DerivedFromRules [][]string `json:"derived-from-rules"`
						Rule             string     `json:"rule"`
					} `json:"ingress"`
				} `json:"l4"`
			} `json:"realized"`
		} `json:"policy"`
	} `json:"status"`
}

func countPodsByNode(pods []corev1.Pod) map[string]int {
	counts := make(map[string]int)
	for i := range pods {
		counts[pods[i].Spec.NodeName]++
	}
	return counts
}

func endpointMatchesSelector(endpoint *ciliumEndpoint, selector map[string]any, namespace string) bool {
	if endpoint == nil {
		return false
	}
	identity := make(map[string]string, len(endpoint.Status.Identity.Labels))
	for _, label := range endpoint.Status.Identity.Labels {
		key, value, ok := strings.Cut(label, "=")
		if ok {
			identity[key] = value
		}
	}
	if identity["k8s:io.kubernetes.pod.namespace"] != namespace {
		return false
	}
	matchLabels, _, _ := unstructured.NestedStringMap(selector, "matchLabels")
	for key, value := range matchLabels {
		if identity[identityLabelKey(key)] != value {
			return false
		}
	}
	expressions, _, _ := unstructured.NestedSlice(selector, "matchExpressions")
	for _, raw := range expressions {
		expression, ok := raw.(map[string]any)
		if !ok {
			return false
		}
		key, _ := expression["key"].(string)
		operator, _ := expression["operator"].(string)
		actual, exists := identity[identityLabelKey(key)]
		values := stringSlice(expression["values"])
		contains := false
		for _, value := range values {
			if value == actual {
				contains = true
				break
			}
		}
		switch operator {
		case "In":
			if !exists || !contains {
				return false
			}
		case "NotIn":
			if exists && contains {
				return false
			}
		case "Exists":
			if !exists {
				return false
			}
		case "DoesNotExist":
			if exists {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func identityLabelKey(key string) string {
	if strings.HasPrefix(key, "k8s:") || strings.HasPrefix(key, "reserved:") || strings.HasPrefix(key, "any:") || strings.HasPrefix(key, "container:") {
		return key
	}
	return "k8s:" + key
}

func endpointHasPortMode(endpoint *ciliumEndpoint, port int, wantHTTP bool) bool {
	hasHTTPRedirect := false
	for _, stat := range endpoint.Status.Policy.ProxyStatistics {
		if stat.Location == "ingress" && stat.Port == port && strings.EqualFold(stat.Protocol, "http") && stat.AllocatedProxyPort > 0 {
			hasHTTPRedirect = true
			break
		}
	}
	return hasHTTPRedirect == wantHTTP
}

func policyDeclaresHTTP(policy *unstructured.Unstructured, port int) bool {
	ingress, _, _ := unstructured.NestedSlice(policy.Object, "spec", "ingress")
	for _, rawRule := range ingress {
		rule, ok := rawRule.(map[string]any)
		if !ok {
			continue
		}
		toPorts, _ := rule["toPorts"].([]any)
		for _, rawToPort := range toPorts {
			toPort, ok := rawToPort.(map[string]any)
			if !ok {
				continue
			}
			ports, _ := toPort["ports"].([]any)
			for _, rawPort := range ports {
				portSpec, ok := rawPort.(map[string]any)
				if !ok {
					continue
				}
				if fmt.Sprint(portSpec["port"]) != strconv.Itoa(port) {
					continue
				}
				rules, _ := toPort["rules"].(map[string]any)
				httpRules, exists := rules["http"]
				if list, valid := httpRules.([]any); exists && valid && len(list) > 0 {
					return true
				}
			}
		}
	}
	return false
}

func (r *KubernetesRuntime) endpoints(ctx context.Context, agent string) ([]ciliumEndpoint, error) {
	output, err := r.runCilium(ctx, agent, "endpoint", "list", "-o", "json")
	if err != nil {
		return nil, fmt.Errorf("list Cilium endpoints on %s: %w", agent, err)
	}
	var endpoints []ciliumEndpoint
	if err := json.Unmarshal(output, &endpoints); err != nil {
		return nil, fmt.Errorf("decode Cilium endpoints on %s: %w", agent, err)
	}
	return endpoints, nil
}

func (r *KubernetesRuntime) runCilium(ctx context.Context, agent string, args ...string) ([]byte, error) {
	command := r.Command
	if command == nil {
		command = r.kubectl
	}
	commandArgs := []string{"-n", ciliumNamespace, "exec", agent, "--", "cilium-dbg"}
	commandArgs = append(commandArgs, args...)
	output, err := command(ctx, commandArgs...)
	if err != nil {
		return output, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(output)))
	}
	return output, nil
}

func (r *KubernetesRuntime) kubectl(ctx context.Context, args ...string) ([]byte, error) {
	all := []string{}
	if r.Kubeconfig != "" {
		all = append(all, "--kubeconfig", r.Kubeconfig)
	}
	all = append(all, "--request-timeout=15s")
	all = append(all, args...)
	path, err := exec.LookPath("kubectl")
	if err != nil {
		return nil, fmt.Errorf("find kubectl: %w", err)
	}
	output, err := exec.CommandContext(ctx, path, all...).CombinedOutput()
	return output, err
}

// EnvironmentActor chooses a stable local username for suspension audit metadata.
func EnvironmentActor() string {
	if actor := strings.TrimSpace(os.Getenv("USER")); actor != "" {
		return actor
	}
	return "platformctl"
}
