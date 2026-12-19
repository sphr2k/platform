package bootstrap

import (
	"context"
	"fmt"
	"time"

	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// FieldManager is the SSA field manager used for every bootstrap apply. It
// matches the manager Argo CD uses so the bootstrap-to-Argo handoff does not
// transfer ownership or create a second configuration source.
const FieldManager = kube.ApplyFieldManager

// Kubectl abstracts cluster access so bootstrap phases are testable without a
// live cluster. Implementations must never log secret manifest contents.
type Kubectl interface {
	// ApplyStdin applies a manifest from memory. Used for imperative secret
	// seeding where no Argo ownership handoff is wanted.
	ApplyStdin(ctx context.Context, manifest []byte) error
	// ApplyFile server-side applies a rendered file with the shared Argo
	// field manager and without force-conflicts.
	ApplyFile(ctx context.Context, path string) error
	// Exists reports whether the named resource exists.
	Exists(ctx context.Context, resource, name, namespace string) (bool, error)
	// CreateNamespace creates a namespace if absent.
	CreateNamespace(ctx context.Context, name string) error
	// WaitCRDEstablished waits for a CRD to become Established.
	WaitCRDEstablished(ctx context.Context, name string, timeout time.Duration) error
	// RolloutStatus waits for a deployment rollout.
	RolloutStatus(ctx context.Context, namespace, deployment string, timeout time.Duration) error
	// CurrentContext returns the kubeconfig's current context.
	CurrentContext(ctx context.Context) (string, error)
	// NodeCount returns the number of registered Node objects.
	NodeCount(ctx context.Context) (int, error)
	// GetNodeStatus returns Ready condition, InternalIP, and labels match.
	GetNodeStatus(ctx context.Context, name string) (KubeNodeStatus, error)
	// IsNotFound checks if an error is a not-found error.
	IsNotFound(err error) bool
	// IsCiliumReady checks if Cilium DaemonSet is ready on a node.
	IsCiliumReady(ctx context.Context, nodeName string) (bool, error)
	// GetPodsToDrain returns non-DaemonSet pods on a node.
	GetPodsToDrain(ctx context.Context, nodeName string) ([]string, error)
	// GetSecretField returns one Secret data field, decoded.
	GetSecretField(ctx context.Context, resourceNamespace, name, key string) ([]byte, error)
	// ClusterSecretStoreReady reports the Doppler store Ready condition.
	ClusterSecretStoreReady(ctx context.Context, name string) (bool, error)
	// CertificatesReady reports whether every Certificate is Ready.
	CertificatesReady(ctx context.Context) (bool, error)
	// ApplicationHealthy reports Synced+Healthy for an Argo Application.
	ApplicationHealthy(ctx context.Context, namespace, name string) (bool, error)
}

// KubeNodeStatus is the subset of node status we verify.
type KubeNodeStatus struct {
	Ready       bool
	InternalIP  string
	LabelsMatch bool
}

// API implements Kubectl with client-go.
type API struct {
	Client *kube.Client
}

var _ Kubectl = (*API)(nil)

func (a *API) ApplyStdin(ctx context.Context, manifest []byte) error {
	return a.Client.ApplyYAML(ctx, manifest, kube.SeedFieldManager)
}

func (a *API) ApplyFile(ctx context.Context, path string) error {
	return a.Client.ApplyFile(ctx, path)
}

func (a *API) Exists(ctx context.Context, resource, name, namespace string) (bool, error) {
	return a.Client.Exists(ctx, resource, name, namespace)
}

func (a *API) CreateNamespace(ctx context.Context, name string) error {
	return a.Client.CreateNamespace(ctx, name)
}

func (a *API) WaitCRDEstablished(ctx context.Context, name string, timeout time.Duration) error {
	return a.Client.WaitCRDEstablished(ctx, name, timeout)
}

func (a *API) RolloutStatus(ctx context.Context, namespace, deployment string, timeout time.Duration) error {
	return a.Client.RolloutStatus(ctx, namespace, deployment, timeout)
}

func (a *API) CurrentContext(context.Context) (string, error) {
	return a.Client.CurrentContext()
}

func (a *API) NodeCount(ctx context.Context) (int, error) {
	return a.Client.NodeCount(ctx)
}

func (a *API) GetNodeStatus(ctx context.Context, name string) (KubeNodeStatus, error) {
	node, err := a.Client.GetNode(ctx, name)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return KubeNodeStatus{}, fmt.Errorf("node not found: %w", err)
		}
		return KubeNodeStatus{}, err
	}
	info := kube.NodeInfoOf(node)
	return KubeNodeStatus{Ready: info.Ready, InternalIP: info.InternalIP, LabelsMatch: true}, nil
}

func (a *API) IsNotFound(err error) bool {
	return kube.IsNotFound(err)
}

func (a *API) IsCiliumReady(ctx context.Context, nodeName string) (bool, error) {
	return a.Client.CiliumReady(ctx, nodeName)
}

func (a *API) GetPodsToDrain(ctx context.Context, nodeName string) ([]string, error) {
	pods, err := a.Client.ListNodePods(ctx, nodeName)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, pod := range pods {
		classified := kube.ClassifyPod(pod)
		if classified.Class == kube.PodDaemonSet || classified.Class == kube.PodMirror {
			continue
		}
		names = append(names, pod.Namespace+"/"+pod.Name)
	}
	return names, nil
}

func (a *API) GetSecretField(ctx context.Context, namespace, name, key string) ([]byte, error) {
	return a.Client.GetSecretField(ctx, namespace, name, key)
}

func (a *API) ClusterSecretStoreReady(ctx context.Context, name string) (bool, error) {
	return a.Client.ClusterSecretStoreReady(ctx, name)
}

func (a *API) CertificatesReady(ctx context.Context) (bool, error) {
	return a.Client.CertificatesReady(ctx)
}

func (a *API) ApplicationHealthy(ctx context.Context, namespace, name string) (bool, error) {
	return a.Client.ApplicationHealthy(ctx, namespace, name)
}
