package node

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
	"golang.org/x/term"
)

// Replacer replaces an existing cattle/disposable node.
type Replacer struct {
	Creator
	Drain DrainFunc
	In    io.Reader
	Out   io.Writer
	IsTTY bool
}

// ReplaceResult is the non-secret replacement summary.
type ReplaceResult struct {
	CreateResult
	PreviousProviderID string
	PreviousPublicIPv4 string
}

// RecoverExisting clears stale Kubernetes state and bootstraps the server
// already assigned to a Spot pool, preserving the pool and its public address.
func (r *Replacer) RecoverExisting(ctx context.Context, node config.Node, yes bool) (*CreateResult, error) {
	if node.Provider != config.ProviderSpot {
		return nil, fmt.Errorf("in-place recovery is only supported for Spot nodes")
	}
	r.start(PhaseDetect)
	state, err := r.Provider.Inspect(ctx, node)
	if err != nil {
		err = fmt.Errorf("inspect provider: %w", err)
		r.fail(PhaseDetect, err)
		return nil, err
	}
	if !state.Exists {
		err = fmt.Errorf("Spot node %q has no existing pool to recover", node.Name)
		r.fail(PhaseDetect, err)
		return nil, err
	}
	if preflight, ok := r.Provider.(backend.RecoveryPreflight); ok {
		if err := preflight.CheckRecovery(ctx, node); err != nil {
			r.fail(PhaseDetect, err)
			return nil, err
		}
	}
	if state.IPv4 == "" {
		err = fmt.Errorf("Spot node %q has no assigned server address to recover", node.Name)
		r.fail(PhaseDetect, err)
		return nil, err
	}
	r.succeed(PhaseDetect, Detail{Label: "provider", Value: state.ID}, Detail{Label: "address", Value: state.IPv4})
	if err := ConfirmName(node.Name, r.In, r.Out, r.IsTTY, yes); err != nil {
		return nil, err
	}
	r.start(PhaseRemoveStalePods)
	pods, err := r.forceDeleteNodePods(ctx, node.Name)
	if err != nil {
		r.fail(PhaseRemoveStalePods, err)
		return nil, err
	}
	r.succeed(PhaseRemoveStalePods, Detail{Label: "pods", Value: fmt.Sprintf("%d", pods)})
	r.start(PhaseDeleteStaleNode)
	if err := r.Kube.DeleteNode(ctx, node.Name); err != nil {
		err = fmt.Errorf("delete stale kubernetes node: %w", err)
		r.fail(PhaseDeleteStaleNode, err)
		return nil, err
	}
	r.succeed(PhaseDeleteStaleNode)
	return r.BootstrapExisting(ctx, node)
}

// Replace drains, deletes, then follows the create path.
func (r *Replacer) Replace(ctx context.Context, node config.Node, yes bool) (*ReplaceResult, error) {
	if err := rejectPet(node); err != nil {
		return nil, err
	}
	r.start(PhaseDetect)
	state, err := r.Provider.Inspect(ctx, node)
	if err != nil {
		err = fmt.Errorf("inspect provider: %w", err)
		r.fail(PhaseDetect, err)
		return nil, err
	}
	if !state.Exists {
		err = fmt.Errorf("node %q does not exist at provider", node.Name)
		r.fail(PhaseDetect, err)
		return nil, err
	}
	if err := ConfirmName(node.Name, r.In, r.Out, r.IsTTY, yes); err != nil {
		return nil, err
	}

	lost, err := r.nodeLost(ctx, node.Name)
	if err != nil {
		r.fail(PhaseDetect, err)
		return nil, err
	}
	r.succeed(PhaseDetect, Detail{Label: "provider", Value: state.ID}, Detail{Label: "address", Value: state.IPv4}, Detail{Label: "lost", Value: fmt.Sprintf("%t", lost)})
	if lost {
		r.skip(PhaseDrain, Detail{Value: "worker is not reachable"})
	} else {
		r.start(PhaseDrain)
		if err := r.drain(ctx, node.Name); err != nil {
			err = fmt.Errorf("drain: %w", err)
			r.fail(PhaseDrain, err)
			return nil, err
		}
		r.succeed(PhaseDrain)
	}
	if providerReplacer, ok := r.Provider.(backend.InstanceReplacer); ok {
		if lost {
			r.start(PhaseRemoveStalePods)
			pods, err := r.forceDeleteNodePods(ctx, node.Name)
			if err != nil {
				r.fail(PhaseRemoveStalePods, err)
				return nil, err
			}
			r.succeed(PhaseRemoveStalePods, Detail{Label: "pods", Value: fmt.Sprintf("%d", pods)})
		} else {
			r.skip(PhaseRemoveStalePods, Detail{Value: "worker drained cleanly"})
		}
		r.start(PhaseDeleteStaleNode)
		if err := r.Kube.DeleteNode(ctx, node.Name); err != nil {
			err = fmt.Errorf("delete stale kubernetes node: %w", err)
			r.fail(PhaseDeleteStaleNode, err)
			return nil, err
		}
		r.succeed(PhaseDeleteStaleNode)
		created, err := r.replaceProviderInstance(ctx, node, providerReplacer)
		if err != nil {
			return nil, err
		}
		return &ReplaceResult{CreateResult: *created, PreviousProviderID: state.ID, PreviousPublicIPv4: state.IPv4}, nil
	}
	r.start(PhaseDeleteProvider)
	if err := r.Provider.Delete(ctx, node); err != nil {
		err = fmt.Errorf("delete provider: %w", err)
		r.fail(PhaseDeleteProvider, err)
		return nil, err
	}
	r.succeed(PhaseDeleteProvider, Detail{Label: "provider", Value: state.ID}, Detail{Label: "address", Value: state.IPv4})
	if lost {
		r.start(PhaseRemoveStalePods)
		pods, err := r.forceDeleteNodePods(ctx, node.Name)
		if err != nil {
			r.fail(PhaseRemoveStalePods, err)
			return nil, err
		}
		r.succeed(PhaseRemoveStalePods, Detail{Label: "pods", Value: fmt.Sprintf("%d", pods)})
	} else {
		r.skip(PhaseRemoveStalePods, Detail{Value: "worker drained cleanly"})
	}
	r.start(PhaseDeleteStaleNode)
	if err := r.Kube.DeleteNode(ctx, node.Name); err != nil {
		err = fmt.Errorf("delete stale kubernetes node: %w", err)
		r.fail(PhaseDeleteStaleNode, err)
		return nil, err
	}
	r.succeed(PhaseDeleteStaleNode)
	created, err := r.Create(ctx, node)
	if err != nil {
		return nil, fmt.Errorf("%w; provider already deleted — fail forward with: node create %s", err, node.Name)
	}
	return &ReplaceResult{
		CreateResult:       *created,
		PreviousProviderID: state.ID,
		PreviousPublicIPv4: state.IPv4,
	}, nil
}

func (r *Replacer) nodeLost(ctx context.Context, nodeName string) (bool, error) {
	current, err := r.Kube.GetNode(ctx, nodeName)
	if kube.IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("get kubernetes node: %w", err)
	}
	return !kube.NodeInfoOf(current).Ready, nil
}

func (r *Replacer) forceDeleteNodePods(ctx context.Context, nodeName string) (int, error) {
	pods, err := r.Kube.ListNodePods(ctx, nodeName)
	if err != nil {
		return 0, fmt.Errorf("list stale pods on %s: %w", nodeName, err)
	}
	for _, pod := range pods {
		if err := r.Kube.ForceDeletePod(ctx, pod.Namespace, pod.Name); err != nil {
			return 0, fmt.Errorf("force delete stale pod %s/%s: %w", pod.Namespace, pod.Name, err)
		}
	}
	return len(pods), nil
}

func (r *Replacer) drain(ctx context.Context, nodeName string) error {
	if r.Drain != nil {
		return r.Drain(ctx, nodeName)
	}
	typed, ok := r.Kube.(kube.DrainClient)
	if !ok {
		return fmt.Errorf("drain requires typed kube client")
	}
	drainer := &kube.Drainer{Client: typed}
	return drainer.Drain(ctx, nodeName)
}

// ConfirmName requires the exact node name on a TTY, or --yes.
func ConfirmName(name string, in io.Reader, out io.Writer, tty, yes bool) error {
	if yes {
		return nil
	}
	if !tty {
		return fmt.Errorf("non-interactive replace requires --yes")
	}
	if out != nil {
		fmt.Fprintf(out, "type %s to confirm replacement: ", name)
	}
	if in == nil {
		return fmt.Errorf("confirmation refused")
	}
	reader := bufio.NewReader(in)
	got, err := reader.ReadString('\n')
	if err != nil && strings.TrimSpace(got) == "" {
		return fmt.Errorf("confirmation refused: %w", err)
	}
	if strings.TrimSpace(got) != name {
		return fmt.Errorf("confirmation refused")
	}
	return nil
}

// DetectTTY reports whether the file descriptor is a terminal.
func DetectTTY(fd uintptr) bool {
	return term.IsTerminal(int(fd))
}
