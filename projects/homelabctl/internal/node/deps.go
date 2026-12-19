package node

import (
	"context"
	"time"

	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	corev1 "k8s.io/api/core/v1"
)

// Phase is a stable, UI-independent node workflow phase.
type Phase string

const (
	PhaseCleanupResources Phase = "cleanup-resources"
	PhaseDetect           Phase = "detect"
	PhaseDrain            Phase = "drain"
	PhaseDeleteProvider   Phase = "delete-provider"
	PhaseReplaceProvider  Phase = "replace-provider"
	PhaseRemoveStalePods  Phase = "remove-stale-pods"
	PhaseDeleteStaleNode  Phase = "delete-stale-node"
	PhaseWaitReplacement  Phase = "wait-replacement"
	PhaseBootstrap        Phase = "bootstrap"
	PhaseHostConfig       Phase = "host-config"
	PhaseWaitKubernetes   Phase = "wait-kubernetes"
	PhaseWaitDataplane    Phase = "wait-dataplane"
)

// Detail is human-readable context for a completed workflow phase.
type Detail struct {
	Label string
	Value string
}

// Progress is the domain boundary for node operation progress. It deliberately
// contains no terminal, Bubble Tea, or styling concepts.
type Progress interface {
	Start(Phase)
	Succeed(Phase, ...Detail)
	Fail(Phase, error)
	Skip(Phase, ...Detail)
}

// Provider is the inspect/create/delete surface used by node workflows.
type Provider interface {
	Inspect(context.Context, config.Node) (backend.State, error)
	Create(context.Context, config.Node, string) (backend.CreateResult, error)
	Update(context.Context, config.Node) error
	Delete(context.Context, config.Node) error
	Verify(context.Context, config.Node) error
}

// ExistingBootstrapper reprovisions a provider-assigned server without
// deleting the stable provider resource that owns it.
type ExistingBootstrapper = backend.ExistingBootstrapper

// Renderer renders the public host initialization.
type Renderer interface {
	Render(node config.Node, join []byte) (string, error)
}

// SSH waits for reachability and cloud-init completion.
type SSH interface {
	Reachable(ctx context.Context, host, user string, timeout time.Duration) error
	WaitCloudInit(ctx context.Context, host, user string, timeout time.Duration) error
}

// HostConfig checks and converges repository-owned host configuration over SSH.
type HostConfig interface {
	Check(context.Context, config.Node, string) ([]string, error)
	Apply(context.Context, config.Node, string) error
}

// Cluster is the typed Kubernetes surface create/replace need.
type Cluster interface {
	GetNode(ctx context.Context, name string) (*corev1.Node, error)
	DeleteNode(ctx context.Context, name string) error
	Cordon(ctx context.Context, name string) error
	Uncordon(ctx context.Context, name string) error
	ListNodePods(ctx context.Context, nodeName string) ([]corev1.Pod, error)
	ForceDeletePod(ctx context.Context, namespace, name string) error
	Evict(ctx context.Context, namespace, name string) error
	CiliumReady(ctx context.Context, nodeName string) (bool, error)
	EnsureLabels(ctx context.Context, nodeName string, labels map[string]string) error
	EnsureNodeAnnotations(ctx context.Context, nodeName string, annotations map[string]string) error
}

// DrainFunc performs a PDB-aware drain. Tests replace it to observe ordering.
type DrainFunc func(ctx context.Context, nodeName string) error

// ResourceCleaner discovers or removes node-exclusive resources after retirement.
// dryRun must never mutate; returned identifiers make residual cleanup visible.
type ResourceCleaner interface {
	CleanupResources(context.Context, config.Node, bool) ([]string, error)
}

type IdentityCleaner interface {
	CleanupNodeIdentity(context.Context, string, bool) ([]string, error)
}
