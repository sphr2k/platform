package node

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// Creator provisions a cattle or disposable node end-to-end.
type Creator struct {
	HostOnly   bool
	Worker     HostConfig
	Provider   Provider
	Renderer   Renderer
	SSH        SSH
	HostConfig HostConfig
	Kube       Cluster
	Progress   Progress
	Timeout    time.Duration
	Poll       time.Duration
	SSHWait    time.Duration
}

// CreateResult is the non-secret success summary.
type CreateResult struct {
	NodeName    string
	ProviderID  string
	PublicIPv4  string
	CiliumReady bool
}

// Create follows the exact preflight and completion order from the design.
func (c *Creator) Create(ctx context.Context, node config.Node) (*CreateResult, error) {
	if err := rejectPet(node); err != nil {
		return nil, err
	}
	state, err := c.Provider.Inspect(ctx, node)
	if err != nil {
		return nil, fmt.Errorf("inspect provider: %w", err)
	}
	if state.Exists {
		return nil, fmt.Errorf("node %q already exists at provider", node.Name)
	}
	if err := c.handleStaleNode(ctx, node); err != nil {
		return nil, err
	}
	if err := validateDeclaration(node); err != nil {
		return nil, err
	}
	return c.provision(ctx, node, c.Provider.Create, PhaseWaitReplacement, "provider create", "node create "+node.Name)
}

// BootstrapExisting provisions the server assigned to an existing provider
// resource and then waits for the normal node and dataplane readiness gates.
func (c *Creator) BootstrapExisting(ctx context.Context, node config.Node) (*CreateResult, error) {
	if err := rejectPet(node); err != nil {
		return nil, err
	}
	bootstrapper, ok := c.Provider.(ExistingBootstrapper)
	if !ok {
		return nil, fmt.Errorf("provider %s does not support in-place bootstrap", node.Provider)
	}
	if err := validateDeclaration(node); err != nil {
		return nil, err
	}
	return c.provision(ctx, node, bootstrapper.BootstrapExisting, PhaseBootstrap, "provider bootstrap", "node apply "+node.Name)
}

func (c *Creator) replaceProviderInstance(ctx context.Context, node config.Node, replacer backend.InstanceReplacer) (*CreateResult, error) {
	return c.provision(ctx, node, replacer.ReplaceInstance, PhaseReplaceProvider, "provider instance replacement", "node apply "+node.Name)
}

type provisionFunc func(context.Context, config.Node, string) (backend.CreateResult, error)

func (c *Creator) provision(ctx context.Context, node config.Node, provision provisionFunc, phase Phase, action, retry string) (*CreateResult, error) {

	c.start(phase)
	data, err := c.Renderer.Render(node, nil)
	if err != nil {
		c.fail(phase, err)
		return nil, err
	}
	result, err := provision(ctx, node, data)
	if err != nil {
		c.fail(phase, err)
		return nil, err
	}
	if err = c.Provider.Verify(ctx, node); err != nil {
		return nil, err
	}
	if err = c.waitCloudInit(ctx, result.PublicIPv4, node.Auth.Username); err != nil {
		return nil, fmt.Errorf("cloud-init: %w", err)
	}
	c.succeed(phase)
	c.start(PhaseHostConfig)
	if c.HostConfig == nil {
		return nil, fmt.Errorf("worker bootstrap is not configured")
	}
	if bootstrapper, ok := c.HostConfig.(interface {
		Bootstrap(context.Context, config.Node, string) error
	}); ok {
		err = bootstrapper.Bootstrap(ctx, node, result.PublicIPv4)
	} else {
		err = c.HostConfig.Apply(ctx, node, result.PublicIPv4)
	}
	if err != nil {
		c.fail(PhaseHostConfig, err)
		return nil, err
	}
	c.succeed(PhaseHostConfig)
	c.start(PhaseWaitKubernetes)
	info, err := c.waitNode(ctx, node)
	if err != nil {
		return nil, err
	}
	c.succeed(PhaseWaitKubernetes, Detail{Label: "address", Value: info.InternalIP})
	if node.CiliumIPv6PodCIDR != "" {
		if err = c.Kube.EnsureNodeAnnotations(ctx, node.Name, map[string]string{kube.CiliumIPv6PodCIDRAnnotation: node.CiliumIPv6PodCIDR}); err != nil {
			return nil, err
		}
	}
	c.start(PhaseWaitDataplane)
	ready, err := c.waitDataplane(ctx, node.Name)
	if err != nil {
		return nil, err
	}
	c.succeed(PhaseWaitDataplane)
	return &CreateResult{NodeName: node.Name, ProviderID: result.ProviderID, PublicIPv4: result.PublicIPv4, CiliumReady: ready}, nil
}

func (c *Creator) handleStaleNode(ctx context.Context, node config.Node) error {
	current, err := c.Kube.GetNode(ctx, node.Name)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("get kubernetes node: %w", err)
	}
	info := kube.NodeInfoOf(current)
	if info.Ready {
		return fmt.Errorf("kubernetes node %q is Ready; refuse create", node.Name)
	}
	if info.ProviderID == "" {
		return fmt.Errorf("stale kubernetes node %q has no providerID; refuse create", node.Name)
	}
	external := "external://" + uuid.NewSHA1(uuid.NameSpaceDNS, []byte(node.Name+".homelab.sphr2k.io")).String()
	if info.ProviderID != external && !providerIDBelongs(info.ProviderID, node.Provider) {
		return fmt.Errorf("stale kubernetes node %q providerID %s does not belong to %s", node.Name, info.ProviderID, node.Provider)
	}
	c.start(PhaseDeleteStaleNode)
	if err := c.Kube.DeleteNode(ctx, node.Name); err != nil {
		err = fmt.Errorf("delete stale node: %w", err)
		c.fail(PhaseDeleteStaleNode, err)
		return err
	}
	c.succeed(PhaseDeleteStaleNode)
	return nil
}

func providerIDBelongs(providerID string, provider config.Provider) bool {
	switch provider {
	case config.ProviderHCloud:
		return strings.HasPrefix(providerID, "hcloud://")
	case config.ProviderSpot:
		return strings.HasPrefix(providerID, "spot://")
	case config.ProviderOCI:
		return strings.HasPrefix(providerID, "oci://")
	case config.ProviderESXi:
		return strings.Contains(providerID, "vsphere") || strings.HasPrefix(providerID, "esxi://")
	default:
		return false
	}
}

func validateDeclaration(node config.Node) error {
	if node.Auth.Username == "" || node.Auth.SSHPublicKey == "" {
		return fmt.Errorf("node %q is missing SSH auth", node.Name)
	}
	if node.Provider == config.ProviderHCloud {
		if node.Image.Name == "" || node.Placement.Location == "" || node.Placement.ServerType == "" {
			return fmt.Errorf("node %q is missing HCloud image or placement", node.Name)
		}
	}
	if node.Provider == config.ProviderSpot {
		if node.Image.Name == "" || node.Placement.Location == "" || node.Placement.ServerType == "" || node.Placement.Org == "" || node.Placement.Cloudspace == "" || node.Placement.Pool == "" || node.Placement.BidPrice == "" {
			return fmt.Errorf("node %q is missing Spot image or placement", node.Name)
		}
	}
	if node.Provider == config.ProviderESXi && node.Image.URL == "" {
		return fmt.Errorf("node %q is missing ESXi image URL", node.Name)
	}
	if node.Provider == config.ProviderOCI && (node.Name != "homelab-node-3" || node.Placement.Location != "eu-frankfurt-1" || node.Placement.ServerType != "VM.Standard.A1.Flex" || node.Placement.AvailabilityDomain != "1" || node.Resources.CPU != 2 || node.Resources.MemoryMiB != 12288 || node.Storage.DiskGiB != 200 || node.Image.Name != "ubuntu-24.04-arm64" || node.Placement.VCNCIDR != "10.72.0.0/16" || node.Placement.SubnetCIDR != "10.72.0.0/24") {
		return fmt.Errorf("node %q OCI declaration is outside the Always Free A1 envelope", node.Name)
	}
	return nil
}

func rejectPet(node config.Node) error {
	if node.Lifecycle == config.LifecyclePet {
		return fmt.Errorf("node %q is declared pet; refused before any mutation", node.Name)
	}
	if node.Lifecycle != config.LifecycleCattle && node.Lifecycle != config.LifecycleDisposable {
		return fmt.Errorf("node %q lifecycle %q is not createable", node.Name, node.Lifecycle)
	}
	return nil
}

func (c *Creator) waitCloudInit(ctx context.Context, host, user string) error {
	if host == "" {
		return fmt.Errorf("provider assigned no address")
	}
	timeout := c.SSHWait
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(c.timeout())
	for time.Now().Before(deadline) {
		if err := c.SSH.Reachable(ctx, host, user, timeout); err == nil {
			return c.SSH.WaitCloudInit(ctx, host, user, c.timeout())
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.poll()):
		}
	}
	return fmt.Errorf("timeout waiting for SSH on %s", host)
}

func (c *Creator) waitNode(ctx context.Context, node config.Node) (kube.NodeInfo, error) {
	deadline := time.Now().Add(c.timeout())
	var last string
	for time.Now().Before(deadline) {
		current, err := c.Kube.GetNode(ctx, node.Name)
		if err != nil && !apierrors.IsNotFound(err) {
			return kube.NodeInfo{}, err
		}
		if err == nil {
			info := kube.NodeInfoOf(current)
			if info.Ready {
				ok, missing := kube.LabelsMatch(info.Labels, node.Labels)
				if !ok {
					return info, fmt.Errorf("declared labels missing or different: %s", strings.Join(missing, ", "))
				}
				return info, nil
			}
			last = "not Ready"
		} else {
			last = "not registered"
		}
		select {
		case <-ctx.Done():
			return kube.NodeInfo{}, ctx.Err()
		case <-time.After(c.poll()):
		}
	}
	return kube.NodeInfo{}, fmt.Errorf("timeout waiting for node %s (%s)", node.Name, last)
}

func (c *Creator) waitDataplane(ctx context.Context, nodeName string) (bool, error) {
	deadline := time.Now().Add(c.timeout())
	var ciliumErr error
	for time.Now().Before(deadline) {
		cilium, err := c.Kube.CiliumReady(ctx, nodeName)
		ciliumErr = err
		if cilium && ciliumErr == nil {
			return true, nil
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(c.poll()):
		}
	}
	if ciliumErr != nil {
		return false, ciliumErr
	}
	return false, fmt.Errorf("timeout waiting for cilium on %s", nodeName)
}

func (c *Creator) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 10 * time.Minute
}

func (c *Creator) poll() time.Duration {
	if c.Poll > 0 {
		return c.Poll
	}
	return 5 * time.Second
}

func (c *Creator) start(phase Phase) {
	if c.Progress != nil {
		c.Progress.Start(phase)
	}
}

func (c *Creator) succeed(phase Phase, details ...Detail) {
	if c.Progress != nil {
		c.Progress.Succeed(phase, details...)
	}
}

func (c *Creator) fail(phase Phase, err error) {
	if c.Progress != nil {
		c.Progress.Fail(phase, err)
	}
}

func (c *Creator) skip(phase Phase, details ...Detail) {
	if c.Progress != nil {
		c.Progress.Skip(phase, details...)
	}
}
