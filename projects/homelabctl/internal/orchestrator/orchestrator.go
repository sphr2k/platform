package orchestrator

import (
	"context"
	"fmt"
	"time"

	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

type Interface interface {
	Inspect(ctx context.Context, node config.Node) (backend.State, error)
	Create(ctx context.Context, node config.Node, userData string) (backend.CreateResult, error)
	Update(ctx context.Context, node config.Node) error
	Delete(ctx context.Context, node config.Node) error
	Verify(ctx context.Context, node config.Node) error
}

type Orchestrator struct {
	backends       map[config.Provider]backend.Backend
	verifyAttempts int
	verifyInterval time.Duration
}

func New(backends map[config.Provider]backend.Backend) *Orchestrator {
	return &Orchestrator{backends: backends, verifyAttempts: 1}
}

func NewWithRetry(backends map[config.Provider]backend.Backend, attempts int, interval time.Duration) *Orchestrator {
	if attempts < 1 {
		attempts = 1
	}
	return &Orchestrator{backends: backends, verifyAttempts: attempts, verifyInterval: interval}
}

var _ Interface = (*Orchestrator)(nil)

func (o *Orchestrator) Inspect(ctx context.Context, node config.Node) (backend.State, error) {
	provider, err := o.backend(node)
	if err != nil {
		return backend.State{}, err
	}
	return provider.Inspect(ctx, node)
}

func (o *Orchestrator) Create(ctx context.Context, node config.Node, userData string) (backend.CreateResult, error) {
	if node.Lifecycle == config.LifecyclePet {
		return backend.CreateResult{}, fmt.Errorf("node %q is pet; pet nodes cannot be created", node.Name)
	}
	provider, err := o.backend(node)
	if err != nil {
		return backend.CreateResult{}, err
	}
	state, err := provider.Inspect(ctx, node)
	if err != nil {
		return backend.CreateResult{}, fmt.Errorf("inspect node %q: %w", node.Name, err)
	}
	if state.Exists {
		return backend.CreateResult{}, fmt.Errorf("node %q already exists", node.Name)
	}
	result, err := provider.Create(ctx, node, userData)
	if err != nil {
		return backend.CreateResult{}, fmt.Errorf("create node %q: %w", node.Name, err)
	}
	if err := o.verify(ctx, provider, node); err != nil {
		return backend.CreateResult{}, fmt.Errorf("verify node %q: %w", node.Name, err)
	}
	return result, nil
}

// BootstrapExisting forwards the optional in-place bootstrap capability of a
// provider through the orchestrator used by the production runtime.
func (o *Orchestrator) BootstrapExisting(ctx context.Context, node config.Node, userData string) (backend.CreateResult, error) {
	provider, err := o.backend(node)
	if err != nil {
		return backend.CreateResult{}, err
	}
	bootstrapper, ok := provider.(backend.ExistingBootstrapper)
	if !ok {
		return backend.CreateResult{}, fmt.Errorf("provider %q does not support in-place bootstrap", node.Provider)
	}
	result, err := bootstrapper.BootstrapExisting(ctx, node, userData)
	if err != nil {
		return backend.CreateResult{}, fmt.Errorf("bootstrap existing node %q: %w", node.Name, err)
	}
	return result, nil
}

// CheckRecovery forwards a provider recovery preflight through the production
// orchestrator before the node workflow mutates Kubernetes state.
func (o *Orchestrator) CheckRecovery(ctx context.Context, node config.Node) error {
	provider, err := o.backend(node)
	if err != nil {
		return err
	}
	preflight, ok := provider.(backend.RecoveryPreflight)
	if !ok {
		return nil
	}
	return preflight.CheckRecovery(ctx, node)
}

func (o *Orchestrator) AssessRecovery(ctx context.Context, node config.Node) (backend.RecoveryAssessment, error) {
	provider, err := o.backend(node)
	if err != nil {
		return backend.RecoveryAssessment{}, err
	}
	assessor, ok := provider.(backend.RecoveryAssessor)
	if !ok {
		return backend.RecoveryAssessment{}, fmt.Errorf("provider %q does not expose recovery bid status", node.Provider)
	}
	return assessor.AssessRecovery(ctx, node)
}

func (o *Orchestrator) Update(ctx context.Context, node config.Node) error {
	provider, err := o.backend(node)
	if err != nil {
		return err
	}
	return provider.Update(ctx, node)
}

func (o *Orchestrator) Delete(ctx context.Context, node config.Node) error {
	provider, err := o.backend(node)
	if err != nil {
		return err
	}
	return provider.Delete(ctx, node)
}

func (o *Orchestrator) Verify(ctx context.Context, node config.Node) error {
	provider, err := o.backend(node)
	if err != nil {
		return err
	}
	return o.verify(ctx, provider, node)
}

func (o *Orchestrator) Plan(ctx context.Context, node config.Node) (backend.PlanResult, error) {
	provider, err := o.backend(node)
	if err != nil {
		return backend.PlanResult{}, err
	}
	planner, ok := provider.(backend.Planner)
	if !ok {
		return backend.PlanResult{}, nil
	}
	return planner.Plan(ctx, node)
}

func (o *Orchestrator) ReplaceInstance(ctx context.Context, node config.Node, userData string) (backend.CreateResult, error) {
	provider, err := o.backend(node)
	if err != nil {
		return backend.CreateResult{}, err
	}
	replacer, ok := provider.(backend.InstanceReplacer)
	if !ok {
		return backend.CreateResult{}, fmt.Errorf("provider %q does not support an in-place instance replacement", node.Provider)
	}
	return replacer.ReplaceInstance(ctx, node, userData)
}

func (o *Orchestrator) backend(node config.Node) (backend.Backend, error) {
	provider, ok := o.backends[node.Provider]
	if !ok {
		return nil, fmt.Errorf("no backend registered for provider %q", node.Provider)
	}
	return provider, nil
}

func (o *Orchestrator) verify(ctx context.Context, provider backend.Backend, node config.Node) error {
	var err error
	for attempt := 0; attempt < o.verifyAttempts; attempt++ {
		if err = provider.Verify(ctx, node); err == nil {
			return nil
		}
		if attempt+1 < o.verifyAttempts {
			select {
			case <-ctx.Done():
				return fmt.Errorf("verify node %q: %w", node.Name, ctx.Err())
			case <-time.After(o.verifyInterval):
			}
		}
	}
	return fmt.Errorf("verify node %q after %d attempts: %w", node.Name, o.verifyAttempts, err)
}

// CleanupResources is separate from Delete: replacement retains stable resources.
func (o *Orchestrator) CleanupResources(ctx context.Context, node config.Node, dryRun bool) ([]string, error) {
	provider, err := o.backend(node)
	if err != nil {
		return nil, err
	}
	if cleaner, ok := provider.(interface {
		CleanupResources(context.Context, config.Node, bool) ([]string, error)
	}); ok {
		return cleaner.CleanupResources(ctx, node, dryRun)
	}
	return nil, nil
}

func (o *Orchestrator) WaitAbsent(ctx context.Context, node config.Node) error {
	provider, err := o.backend(node)
	if err != nil {
		return err
	}
	if waiter, ok := provider.(interface {
		WaitAbsent(context.Context, config.Node) error
	}); ok {
		return waiter.WaitAbsent(ctx, node)
	}
	for {
		state, err := provider.Inspect(ctx, node)
		if err != nil {
			return err
		}
		if !state.Exists {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
