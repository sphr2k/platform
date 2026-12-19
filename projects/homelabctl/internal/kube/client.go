// Package kube implements typed Kubernetes reads, apply, cordon, eviction, and waits.
package kube

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/restmapper"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	unschedulablePatch          = `{"spec":{"unschedulable":true}}`
	schedulablePatch            = `{"spec":{"unschedulable":false}}`
	ciliumLabel                 = "k8s-app=cilium"
	CiliumIPv6PodCIDRAnnotation = "network.cilium.io/ipv6-pod-cidr"
)

// NodeInfo is the typed subset of Node used by create/status.
type NodeInfo struct {
	Name             string
	Ready            bool
	InternalIP       string
	ProviderID       string
	Labels           map[string]string
	Taints           []corev1.Taint
	CreatedAt        time.Time
	KubeletVersion   string
	OSImage          string
	KernelVersion    string
	Architecture     string
	ContainerRuntime string
	CPU              string
	Memory           string
	Unschedulable    bool
	Pressure         []string
	CiliumHost       string
	CiliumPodCIDR    string
}

// ApplicationStatus is the Argo Application subset used by verify.
type ApplicationStatus struct {
	Sync   string
	Health string
}

// Client is the typed Kubernetes surface used by enrollment, node, status, and bootstrap.
type Client struct {
	typed      kubernetes.Interface
	dynamic    dynamic.Interface
	mapper     meta.RESTMapper
	kubeconfig string
}

// ResolvePath returns an explicit kubeconfig path, or the first existing file
// from the ambient kubectl loading rules (KUBECONFIG, then ~/.kube/config).
func ResolvePath(explicit string) (string, error) {
	if path := strings.TrimSpace(explicit); path != "" {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", fmt.Errorf("resolve kubeconfig: %w", err)
		}
		if info, err := os.Stat(abs); err != nil || info.IsDir() {
			return "", fmt.Errorf("kubeconfig not found: %s", abs)
		}
		return abs, nil
	}
	for _, candidate := range clientcmd.NewDefaultClientConfigLoadingRules().GetLoadingPrecedence() {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			abs, err := filepath.Abs(candidate)
			if err != nil {
				return "", fmt.Errorf("resolve kubeconfig: %w", err)
			}
			return abs, nil
		}
	}
	return "", fmt.Errorf("no kubeconfig found; set --kubeconfig or KUBECONFIG")
}

func loadingRules(kubeconfig string) *clientcmd.ClientConfigLoadingRules {
	if strings.TrimSpace(kubeconfig) == "" {
		return clientcmd.NewDefaultClientConfigLoadingRules()
	}
	return &clientcmd.ClientConfigLoadingRules{ExplicitPath: kubeconfig}
}

// NewFromKubeconfig builds a production client. An empty path uses the ambient
// kubeconfig (KUBECONFIG / ~/.kube/config) and its current context.
func NewFromKubeconfig(kubeconfig string) (*Client, error) {
	path := strings.TrimSpace(kubeconfig)
	if path != "" {
		resolved, err := ResolvePath(path)
		if err != nil {
			return nil, err
		}
		path = resolved
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		loadingRules(path),
		&clientcmd.ConfigOverrides{},
	).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}
	typed, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("kubernetes client: %w", err)
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("dynamic kubernetes client: %w", err)
	}
	mapper := restmapper.NewDeferredDiscoveryRESTMapper(memory.NewMemCacheClient(typed.Discovery()))
	return &Client{typed: typed, dynamic: dyn, mapper: mapper, kubeconfig: path}, nil
}

// New wraps an existing typed client (tests).
func New(typed kubernetes.Interface) *Client {
	return &Client{typed: typed}
}

// NewWithClients wraps injected typed and dynamic clients, primarily for tests.
func NewWithClients(typed kubernetes.Interface, dyn dynamic.Interface) *Client {
	return &Client{typed: typed, dynamic: dyn}
}

// Typed exposes the underlying client-go interface for enrollment.
func (c *Client) Typed() kubernetes.Interface { return c.typed }

// Dynamic exposes the dynamic client for cluster APIs without generated types.
func (c *Client) Dynamic() dynamic.Interface { return c.dynamic }

// CurrentContext returns the kubeconfig current context.
func (c *Client) CurrentContext() (string, error) {
	raw, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		loadingRules(c.kubeconfig),
		&clientcmd.ConfigOverrides{},
	).RawConfig()
	if err != nil {
		return "", fmt.Errorf("load kubeconfig: %w", err)
	}
	if raw.CurrentContext == "" {
		return "", fmt.Errorf("kubeconfig has no current context")
	}
	return raw.CurrentContext, nil
}

// CheckSpotRecoveryPermissions verifies every Kubernetes permission recovery
// will need before it deletes stale pods or a stale Node.
func (c *Client) CheckSpotRecoveryPermissions(ctx context.Context, nodeName string) error {
	type access struct {
		verb, resource, namespace, name string
	}
	var denied []string
	var reviewFailure error
	check := func(required access) bool {
		if reviewFailure != nil {
			return false
		}
		allowed, reason, err := c.canI(ctx, required.verb, required.resource, required.namespace, required.name)
		if err != nil {
			reviewFailure = err
			return false
		}
		if !allowed {
			descriptor := required.resource
			if required.name != "" {
				descriptor += "/" + required.name
			}
			if required.namespace != "" {
				descriptor += " in namespace " + required.namespace
			} else if required.resource == "pods" && required.verb == "list" {
				descriptor += " across all namespaces"
			}
			if reason == "" {
				reason = "not allowed"
			}
			denied = append(denied, fmt.Sprintf("%s %s: %s", required.verb, descriptor, reason))
			return false
		}
		return true
	}

	canListPods := check(access{verb: "list", resource: "pods"})
	check(access{verb: "delete", resource: "nodes", name: nodeName})
	check(access{verb: "create", resource: "secrets", namespace: "kube-system"})
	check(access{verb: "delete", resource: "secrets", namespace: "kube-system"})
	check(access{verb: "get", resource: "configmaps", namespace: "kube-public", name: "cluster-info"})

	if canListPods {
		pods, err := c.ListNodePods(ctx, nodeName)
		if err != nil {
			denied = append(denied, fmt.Sprintf("list pods scheduled on %s: %v", nodeName, err))
		} else {
			for _, pod := range pods {
				check(access{verb: "delete", resource: "pods", namespace: pod.Namespace, name: pod.Name})
			}
		}
	}
	if reviewFailure != nil {
		return fmt.Errorf("Kubernetes recovery permission preflight could not evaluate permissions: %w", reviewFailure)
	}
	if len(denied) > 0 {
		return fmt.Errorf("Kubernetes recovery permission preflight failed: %s", strings.Join(denied, "; "))
	}
	return nil
}

func (c *Client) canI(ctx context.Context, verb, resource, namespace, name string) (bool, string, error) {
	review, err := c.typed.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authorizationv1.SelfSubjectAccessReview{
		Spec: authorizationv1.SelfSubjectAccessReviewSpec{
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Verb:      verb,
				Group:     "",
				Resource:  resource,
				Namespace: namespace,
				Name:      name,
			},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return false, "", fmt.Errorf("SelfSubjectAccessReview: %w", err)
	}
	if review.Status.EvaluationError != "" {
		return false, "", fmt.Errorf("SelfSubjectAccessReview evaluation: %s", review.Status.EvaluationError)
	}
	return review.Status.Allowed, review.Status.Reason, nil
}

// ServerVersion queries /version to prove the API is reachable.
func (c *Client) ServerVersion(ctx context.Context) error {
	_, err := c.typed.Discovery().ServerVersion()
	if err != nil {
		return fmt.Errorf("kubernetes /version: %w", err)
	}
	return nil
}

// GetNode returns a typed Node or a not-found error.
func (c *Client) GetNode(ctx context.Context, name string) (*corev1.Node, error) {
	return c.typed.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
}

// NodeInfoOf converts a Node object to NodeInfo.
func NodeInfoOf(node *corev1.Node) NodeInfo {
	info := NodeInfo{
		Name:             node.Name,
		ProviderID:       node.Spec.ProviderID,
		Labels:           node.Labels,
		Taints:           node.Spec.Taints,
		CreatedAt:        node.CreationTimestamp.Time,
		KubeletVersion:   node.Status.NodeInfo.KubeletVersion,
		OSImage:          node.Status.NodeInfo.OSImage,
		KernelVersion:    node.Status.NodeInfo.KernelVersion,
		Architecture:     node.Status.NodeInfo.Architecture,
		ContainerRuntime: node.Status.NodeInfo.ContainerRuntimeVersion,
		Unschedulable:    node.Spec.Unschedulable,
		CiliumHost:       firstAnnotation(node, "io.cilium.network.ipv4-cilium-host", "network.cilium.io/ipv4-cilium-host"),
		CiliumPodCIDR:    firstAnnotation(node, "io.cilium.network.ipv4-pod-cidr", "network.cilium.io/ipv4-pod-cidr"),
	}
	if cpu := node.Status.Capacity.Cpu(); cpu != nil && !cpu.IsZero() {
		info.CPU = formatCPU(*cpu)
	}
	if mem := node.Status.Capacity.Memory(); mem != nil && !mem.IsZero() {
		info.Memory = formatMemory(*mem)
	}
	for _, cond := range node.Status.Conditions {
		if cond.Type == corev1.NodeReady {
			info.Ready = cond.Status == corev1.ConditionTrue
			continue
		}
		if cond.Status == corev1.ConditionTrue {
			switch cond.Type {
			case corev1.NodeMemoryPressure, corev1.NodeDiskPressure, corev1.NodePIDPressure, corev1.NodeNetworkUnavailable:
				info.Pressure = append(info.Pressure, string(cond.Type))
			}
		}
	}
	for _, addr := range node.Status.Addresses {
		if addr.Type == corev1.NodeInternalIP {
			info.InternalIP = addr.Address
			break
		}
	}
	return info
}

func nodeLabel(node *corev1.Node, key string) string {
	if node.Labels == nil {
		return ""
	}
	return node.Labels[key]
}

func firstAnnotation(node *corev1.Node, keys ...string) string {
	if node.Annotations == nil {
		return ""
	}
	for _, key := range keys {
		if value := node.Annotations[key]; value != "" {
			return value
		}
	}
	return ""
}

func formatCPU(q resource.Quantity) string {
	return strconv.FormatInt(q.Value(), 10)
}

func formatMemory(q resource.Quantity) string {
	bytes := q.Value()
	const gi = int64(1 << 30)
	const mi = int64(1 << 20)
	if bytes >= gi && bytes%gi == 0 {
		return fmt.Sprintf("%dGi", bytes/gi)
	}
	if bytes >= gi {
		return fmt.Sprintf("%.1fGi", float64(bytes)/float64(gi))
	}
	if bytes >= mi {
		return fmt.Sprintf("%dMi", bytes/mi)
	}
	return q.String()
}

// EnsureLabels merges the declared labels onto the Node. Missing nodes are ignored.
func (c *Client) EnsureLabels(ctx context.Context, name string, labels map[string]string) error {
	if len(labels) == 0 {
		return nil
	}
	current, err := c.typed.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if current.Labels == nil {
		current.Labels = map[string]string{}
	}
	changed := false
	for key, value := range labels {
		if current.Labels[key] != value {
			current.Labels[key] = value
			changed = true
		}
	}
	if !changed {
		return nil
	}
	_, err = c.typed.CoreV1().Nodes().Update(ctx, current, metav1.UpdateOptions{})
	return err
}

// EnsureNodeAnnotations merges desired annotations onto an existing Node.
// Missing Nodes are ignored so callers can use it while waiting for enrollment.
func (c *Client) EnsureNodeAnnotations(ctx context.Context, name string, annotations map[string]string) error {
	if len(annotations) == 0 {
		return nil
	}
	current, err := c.typed.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if current.Annotations == nil {
		current.Annotations = map[string]string{}
	}
	changed := false
	for key, value := range annotations {
		if current.Annotations[key] != value {
			current.Annotations[key] = value
			changed = true
		}
	}
	if !changed {
		return nil
	}
	_, err = c.typed.CoreV1().Nodes().Update(ctx, current, metav1.UpdateOptions{})
	return err
}

// DeleteNode deletes a Node object. Missing nodes are ignored.
func (c *Client) DeleteNode(ctx context.Context, name string) error {
	err := c.typed.CoreV1().Nodes().Delete(ctx, name, metav1.DeleteOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// Cordon marks the node unschedulable. Repeated cordon is idempotent.
func (c *Client) Cordon(ctx context.Context, name string) error {
	return c.patchUnschedulable(ctx, name, true)
}

// Uncordon marks the node schedulable.
func (c *Client) Uncordon(ctx context.Context, name string) error {
	return c.patchUnschedulable(ctx, name, false)
}

func (c *Client) patchUnschedulable(ctx context.Context, name string, unschedulable bool) error {
	payload := schedulablePatch
	if unschedulable {
		payload = unschedulablePatch
	}
	var last error
	for attempt := 0; attempt < 5; attempt++ {
		_, err := c.typed.CoreV1().Nodes().Patch(ctx, name, types.StrategicMergePatchType, []byte(payload), metav1.PatchOptions{})
		if err == nil {
			return nil
		}
		if apierrors.IsConflict(err) {
			last = err
			continue
		}
		return err
	}
	return fmt.Errorf("cordon %s: %w", name, last)
}

// ListNodePods returns every pod scheduled on the node.
func (c *Client) ListNodePods(ctx context.Context, nodeName string) ([]corev1.Pod, error) {
	list, err := c.typed.CoreV1().Pods("").List(ctx, metav1.ListOptions{
		FieldSelector: "spec.nodeName=" + nodeName,
	})
	if err != nil {
		return nil, err
	}
	return list.Items, nil
}

// ForceDeletePod removes a pod API object after its node has been confirmed lost.
func (c *Client) ForceDeletePod(ctx context.Context, namespace, name string) error {
	grace := int64(0)
	err := c.typed.CoreV1().Pods(namespace).Delete(ctx, name, metav1.DeleteOptions{GracePeriodSeconds: &grace})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// Evict issues a policy/v1 Eviction for the named pod.
func (c *Client) Evict(ctx context.Context, namespace, name string) error {
	eviction := &policyv1.Eviction{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
	}
	return c.typed.PolicyV1().Evictions(namespace).Evict(ctx, eviction)
}

// IsTooManyRequests reports an HTTP 429 / PDB rejection.
func IsTooManyRequests(err error) bool {
	return apierrors.IsTooManyRequests(err)
}

// IsNotFound reports a Kubernetes not-found error.
func IsNotFound(err error) bool {
	return apierrors.IsNotFound(err)
}

// IsForbidden reports a forbidden error.
func IsForbidden(err error) bool {
	return apierrors.IsForbidden(err)
}

// DataplaneReady reports whether exactly one Ready pod matching labelSelector exists on the node.
func (c *Client) DataplaneReady(ctx context.Context, nodeName, namespace, labelSelector, component string) (bool, error) {
	list, err := c.typed.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{
		LabelSelector: labelSelector,
		FieldSelector: "spec.nodeName=" + nodeName,
	})
	if err != nil {
		return false, fmt.Errorf("%s pods: %w", component, err)
	}
	if len(list.Items) == 0 {
		return false, fmt.Errorf("%s pod absent on %s", component, nodeName)
	}
	ready := 0
	for _, pod := range list.Items {
		if podReady(pod) {
			ready++
		}
	}
	if ready == 0 {
		return false, fmt.Errorf("%s pod on %s is not Ready", component, nodeName)
	}
	return true, nil
}

// CiliumReady reports a Ready Cilium pod on the node.
func (c *Client) CiliumReady(ctx context.Context, nodeName string) (bool, error) {
	return c.DataplaneReady(ctx, nodeName, "kube-system", ciliumLabel, "cilium")
}

func podReady(pod corev1.Pod) bool {
	if pod.Status.Phase != corev1.PodRunning {
		return false
	}
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

// GetSecretData returns Secret.Data for the named secret.
func (c *Client) GetSecretData(ctx context.Context, namespace, name string) (map[string][]byte, error) {
	secret, err := c.typed.CoreV1().Secrets(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	return secret.Data, nil
}

// DeleteSecret deletes a secret. Missing secrets are ignored.
func (c *Client) DeleteSecret(ctx context.Context, namespace, name string) error {
	err := c.typed.CoreV1().Secrets(namespace).Delete(ctx, name, metav1.DeleteOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// GetConfigMap returns a ConfigMap.
func (c *Client) GetConfigMap(ctx context.Context, namespace, name string) (*corev1.ConfigMap, error) {
	return c.typed.CoreV1().ConfigMaps(namespace).Get(ctx, name, metav1.GetOptions{})
}

// NodeCount returns the number of Node objects.
func (c *Client) NodeCount(ctx context.Context) (int, error) {
	list, err := c.typed.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return 0, err
	}
	return len(list.Items), nil
}

// LabelsMatch reports whether every declared label is present with the same value.
func LabelsMatch(actual map[string]string, declared map[string]string) (bool, []string) {
	var missing []string
	for key, want := range declared {
		got, ok := actual[key]
		if !ok || got != want {
			missing = append(missing, key)
		}
	}
	return len(missing) == 0, missing
}

// DecodeUnstructuredStatus extracts sync/health from an unstructured JSON object.
func DecodeUnstructuredStatus(raw []byte) (ApplicationStatus, error) {
	var doc struct {
		Status struct {
			Sync struct {
				Status string `json:"status"`
			} `json:"sync"`
			Health struct {
				Status string `json:"status"`
			} `json:"health"`
		} `json:"status"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ApplicationStatus{}, err
	}
	return ApplicationStatus{Sync: doc.Status.Sync.Status, Health: doc.Status.Health.Status}, nil
}

// WaitReady polls until the node is Ready or the context ends.
func (c *Client) WaitReady(ctx context.Context, name string, interval time.Duration) (NodeInfo, error) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	for {
		node, err := c.GetNode(ctx, name)
		if err != nil && !apierrors.IsNotFound(err) {
			return NodeInfo{}, err
		}
		if err == nil {
			info := NodeInfoOf(node)
			if info.Ready {
				return info, nil
			}
		}
		select {
		case <-ctx.Done():
			return NodeInfo{}, fmt.Errorf("timeout waiting for node %s: %w", name, ctx.Err())
		case <-time.After(interval):
		}
	}
}

// PublicConnection returns only the verified API endpoint and public cluster CA.
func (c *Client) PublicConnection() (string, []byte, error) {
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules(c.kubeconfig), &clientcmd.ConfigOverrides{}).ClientConfig()
	if err != nil {
		return "", nil, err
	}
	if cfg.Insecure || !strings.HasPrefix(cfg.Host, "https://") {
		return "", nil, fmt.Errorf("worker enrollment requires a verified HTTPS API")
	}
	ca := cfg.CAData
	if len(ca) == 0 && cfg.CAFile != "" {
		ca, err = os.ReadFile(cfg.CAFile)
		if err != nil {
			return "", nil, err
		}
	}
	if len(ca) == 0 {
		return "", nil, fmt.Errorf("cluster CA is required for worker enrollment")
	}
	return cfg.Host, ca, nil
}
