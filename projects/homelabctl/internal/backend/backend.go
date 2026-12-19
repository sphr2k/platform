package backend

import (
	"context"

	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

type State struct {
	Exists        bool
	Name          string
	ID            string
	Status        string
	IPv4          string
	IPv6          string
	Type          string
	Location      string
	Image         string
	Created       string
	Locked        bool
	Rescue        bool
	BidPrice      string
	FirewallDrift bool
}

type CreateResult struct {
	ProviderID string
	PublicIPv4 string
}

type Backend interface {
	Inspect(context.Context, config.Node) (State, error)
	Create(context.Context, config.Node, string) (CreateResult, error)
	Update(context.Context, config.Node) error
	Delete(context.Context, config.Node) error
	Verify(context.Context, config.Node) error
}

// PlanResult carries provider identity for revalidation and safe details for operator display.
type PlanResult struct {
	Action  string
	Fields  []string
	Details []string
}

// Planner exposes infrastructure drift without applying it.
type Planner interface {
	Plan(context.Context, config.Node) (PlanResult, error)
}

// InstanceReplacer lets declarative providers replace a VM in one operation
// after the node lifecycle has drained it and rendered fresh join material.
type InstanceReplacer interface {
	ReplaceInstance(context.Context, config.Node, string) (CreateResult, error)
}

// ExistingBootstrapper is an optional provider capability for provisioning a
// server that is already assigned to an existing provider resource.
type ExistingBootstrapper interface {
	BootstrapExisting(context.Context, config.Node, string) (CreateResult, error)
}

// RecoveryPreflight checks that the provider can safely recover a node before
// the workflow removes stale Kubernetes state.
type RecoveryPreflight interface {
	CheckRecovery(context.Context, config.Node) error
}

type RecoveryAssessment struct {
	Assigned          bool
	BidStatus         string
	WonCount          int
	Desired           int
	PoolBid           string
	MarketPrice       string
	CloudspaceStatus  string
	CloudspaceMessage string
}

type RecoveryAssessor interface {
	AssessRecovery(context.Context, config.Node) (RecoveryAssessment, error)
}
