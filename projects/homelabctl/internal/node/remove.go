package node

import (
	"context"
	"fmt"

	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
)

func (a *Applier) planAbsent(ctx context.Context, node config.Node) (*ApplyPlan, error) {
	if err := rejectPet(node); err != nil {
		return nil, err
	}
	if a.HostOnly {
		return nil, fmt.Errorf("state absent cannot be combined with host-only enrollment")
	}
	state, err := a.Provider.Inspect(ctx, node)
	if err != nil {
		return nil, fmt.Errorf("inspect provider: %w", err)
	}
	_, err = a.Kube.GetNode(ctx, node.Name)
	if err != nil && !kube.IsNotFound(err) {
		return nil, fmt.Errorf("get kubernetes node: %w", err)
	}
	details, cleanupErr := a.cleanup(ctx, node, true)
	if cleanupErr != nil {
		return nil, cleanupErr
	}
	if !state.Exists && kube.IsNotFound(err) && len(details) == 0 {
		return &ApplyPlan{Action: actionNoop}, nil
	}
	return &ApplyPlan{Action: "delete", Details: details}, nil
}

// remove retires the instance, then its exclusive resources and identities.
func (a *Applier) remove(ctx context.Context, node config.Node, yes bool) (*ApplyResult, error) {
	if err := ConfirmName(node.Name, a.In, a.Out, a.IsTTY, yes); err != nil {
		return nil, err
	}
	state, err := a.Provider.Inspect(ctx, node)
	if err != nil {
		return nil, fmt.Errorf("inspect provider: %w", err)
	}
	current, err := a.Kube.GetNode(ctx, node.Name)
	if err != nil && !kube.IsNotFound(err) {
		return nil, fmt.Errorf("get kubernetes node: %w", err)
	}
	exists := err == nil
	if exists && kube.NodeInfoOf(current).Ready {
		a.start(PhaseDrain)
		if err := a.drain(ctx, node.Name); err != nil {
			a.fail(PhaseDrain, err)
			return nil, fmt.Errorf("drain: %w", err)
		}
		a.succeed(PhaseDrain)
	} else {
		a.skip(PhaseDrain, Detail{Value: "worker absent or not ready"})
	}
	if state.Exists {
		a.start(PhaseDeleteProvider)
		if err := a.Provider.Delete(ctx, node); err != nil {
			a.fail(PhaseDeleteProvider, err)
			return nil, fmt.Errorf("delete provider: %w", err)
		}
		if waiter, ok := a.Provider.(interface {
			WaitAbsent(context.Context, config.Node) error
		}); ok {
			if err := waiter.WaitAbsent(ctx, node); err != nil {
				a.fail(PhaseDeleteProvider, err)
				return nil, err
			}
		}
		a.succeed(PhaseDeleteProvider)
	} else {
		a.skip(PhaseDeleteProvider, Detail{Value: "provider instance already absent"})
	}
	if exists {
		a.start(PhaseRemoveStalePods)
		if _, err := a.forceDeleteNodePods(ctx, node.Name); err != nil {
			a.fail(PhaseRemoveStalePods, err)
			return nil, err
		}
		a.succeed(PhaseRemoveStalePods)
		a.start(PhaseDeleteStaleNode)
		if err := a.Kube.DeleteNode(ctx, node.Name); err != nil && !kube.IsNotFound(err) {
			a.fail(PhaseDeleteStaleNode, err)
			return nil, err
		}
		a.succeed(PhaseDeleteStaleNode)
	} else {
		a.skip(PhaseRemoveStalePods, Detail{Value: "Kubernetes Node already absent"})
		a.skip(PhaseDeleteStaleNode, Detail{Value: "Kubernetes Node already absent"})
	}
	a.start(PhaseCleanupResources)
	if _, err := a.cleanup(ctx, node, false); err != nil {
		a.fail(PhaseCleanupResources, err)
		return nil, err
	}
	a.succeed(PhaseCleanupResources)
	return &ApplyResult{Action: "delete", PreviousProviderID: state.ID, PreviousPublicIPv4: state.IPv4}, nil
}

func (a *Applier) cleanup(ctx context.Context, node config.Node, dryRun bool) ([]string, error) {
	var details []string
	if cleaner, ok := a.Provider.(ResourceCleaner); ok {
		found, err := cleaner.CleanupResources(ctx, node, dryRun)
		if err != nil {
			return nil, fmt.Errorf("cleanup provider resources: %w", err)
		}
		details = append(details, found...)
	}
	if cleaner, ok := a.Kube.(IdentityCleaner); ok {
		found, err := cleaner.CleanupNodeIdentity(ctx, node.Name, dryRun)
		if err != nil {
			return nil, fmt.Errorf("cleanup Fabrik identity: %w", err)
		}
		details = append(details, found...)
	}
	return details, nil
}
