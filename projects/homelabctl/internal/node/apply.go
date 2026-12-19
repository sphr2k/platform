package node

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

const (
	actionUpdate  = "update"
	actionNoop    = "noop"
	actionReplace = "replace"
	actionCreate  = "create"
	actionRecover = "recover"
)

const (
	fieldKubernetes = "kubernetes"
	fieldHostConfig = "hostConfig"
	fieldLabels     = "labels"
	fieldBid        = "bid"
	fieldFirewall   = "firewall"
	fieldIpv6       = "ipv6"
)

// Applier converges a declared cattle/disposable node.
// Create if absent, recover assigned Spot servers, update mutable fields, or
// replace nodes when their provider identity drifts.
type Applier struct {
	Replacer
}

func (a *Applier) AssessRecovery(ctx context.Context, node config.Node) (backend.RecoveryAssessment, error) {
	assessor, ok := a.Provider.(backend.RecoveryAssessor)
	if !ok {
		return backend.RecoveryAssessment{}, fmt.Errorf("provider %q does not expose recovery bid status", node.Provider)
	}
	return assessor.AssessRecovery(ctx, node)
}

func (a *Applier) PreflightRecoveryPermissions(ctx context.Context, nodeName string) error {
	checker, ok := a.Kube.(interface {
		CheckSpotRecoveryPermissions(context.Context, string) error
	})
	if !ok {
		return fmt.Errorf("Kubernetes client does not support Spot recovery permission preflight")
	}
	return checker.CheckSpotRecoveryPermissions(ctx, nodeName)
}

func (a *Applier) WaitForSpotAssignment(ctx context.Context, node config.Node, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		state, err := a.Provider.Inspect(waitCtx, node)
		if err != nil {
			return fmt.Errorf("inspect Spot assignment: %w", err)
		}
		if state.Exists && state.IPv4 != "" {
			return nil
		}
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("Spot pool %q did not win a server within %s (last bid status %s, bid %s)",
				node.Placement.Pool, timeout, state.Status, state.BidPrice)
		case <-ticker.C:
		}
	}
}

// ApplyPlan is the read-only decision produced before an apply mutates state.
type ApplyPlan struct {
	Action  string   `json:"action" yaml:"action"`
	Fields  []string `json:"fields,omitempty" yaml:"fields,omitempty"`
	Details []string `json:"details,omitempty" yaml:"details,omitempty"`
}

// ApplyResult is the non-secret apply summary.
type ApplyResult struct {
	Action string
	Fields []string
	CreateResult
	PreviousProviderID string
	PreviousPublicIPv4 string
}

// Plan inspects provider and Kubernetes state and decides create, recover,
// update, replace, or noop. It performs no mutation and is the implementation
// behind apply --dry-run.
func (a *Applier) Plan(ctx context.Context, node config.Node) (*ApplyPlan, error) {
	if node.State == "absent" {
		return a.planAbsent(ctx, node)
	}
	if a.HostOnly {
		host := node.Placement.PrimaryIPv4
		if host == "" {
			host = node.Network.IPv4.Address
		}
		if host == "" {
			return nil, fmt.Errorf("existing-host reconciliation needs a declared SSH address")
		}
		changes, err := a.Worker.Check(ctx, node, host)
		if err != nil {
			return nil, err
		}
		if len(changes) == 0 {
			return &ApplyPlan{Action: actionNoop}, nil
		}
		return &ApplyPlan{Action: actionUpdate, Fields: []string{fieldHostConfig}, Details: changes}, nil
	}
	if err := rejectPet(node); err != nil {
		return nil, err
	}
	state, err := a.Provider.Inspect(ctx, node)
	if err != nil {
		return nil, fmt.Errorf("inspect provider: %w", err)
	}
	planner, hasInfrastructurePlan := a.Provider.(backend.Planner)
	if !state.Exists {
		if hasInfrastructurePlan {
			infra, err := planner.Plan(ctx, node)
			if err != nil {
				return nil, fmt.Errorf("plan provider infrastructure: %w", err)
			}
			if infra.Action == "" {
				return &ApplyPlan{Action: actionCreate}, nil
			}
			if infra.Action != actionCreate {
				return nil, fmt.Errorf("provider has no instance but infrastructure plan is %q", infra.Action)
			}
			return &ApplyPlan{Action: infra.Action, Fields: infra.Fields, Details: infra.Details}, nil
		}
		return &ApplyPlan{Action: actionCreate}, nil
	}
	var infrastructurePlan *backend.PlanResult
	if hasInfrastructurePlan {
		infra, err := planner.Plan(ctx, node)
		if err != nil {
			return nil, fmt.Errorf("plan provider infrastructure: %w", err)
		}
		if infra.Action != "" {
			if infra.Action == actionCreate {
				return nil, fmt.Errorf("provider instance exists but infrastructure plan wants to create it")
			}
			if infra.Action != actionReplace && infra.Action != actionUpdate && infra.Action != actionNoop {
				return nil, fmt.Errorf("unsupported provider infrastructure plan %q", infra.Action)
			}
			infrastructurePlan = &infra
		}
	}

	kubeLabels := map[string]string{}
	kubeAnnotations := map[string]string{}
	current, err := a.Kube.GetNode(ctx, node.Name)
	if err == nil {
		if !kube.NodeInfoOf(current).Ready && a.Worker == nil {
			if node.Provider == config.ProviderSpot {
				return &ApplyPlan{Action: actionRecover, Fields: []string{fieldKubernetes}}, nil
			}
			return &ApplyPlan{Action: actionReplace, Fields: []string{fieldKubernetes}}, nil
		}
		kubeLabels = current.Labels
		kubeAnnotations = current.Annotations
	} else if apierrors.IsNotFound(err) && a.Worker == nil {
		if node.Provider == config.ProviderSpot {
			return &ApplyPlan{Action: actionRecover, Fields: []string{fieldKubernetes}}, nil
		}
		return &ApplyPlan{Action: actionReplace, Fields: []string{fieldKubernetes}}, nil
	} else if err != nil && !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("get kubernetes node: %w", err)
	}
	if infrastructurePlan != nil {
		switch infrastructurePlan.Action {
		case actionReplace:
			return &ApplyPlan{Action: actionReplace, Fields: infrastructurePlan.Fields, Details: infrastructurePlan.Details}, nil
		case actionUpdate:
		case actionNoop:
		}
	}

	replaceFields, updateFields := classifyDrift(node, state, kubeLabels)
	if infrastructurePlan != nil && infrastructurePlan.Action == actionUpdate {
		updateFields = append(updateFields, infrastructurePlan.Fields...)
	}
	if node.CiliumIPv6PodCIDR != "" && kubeAnnotations[kube.CiliumIPv6PodCIDRAnnotation] != node.CiliumIPv6PodCIDR {
		updateFields = append(updateFields, "ciliumIPv6PodCIDR")
	}
	var details []string
	if len(replaceFields) == 0 && a.HostConfig != nil {
		changes, err := a.HostConfig.Check(ctx, node, state.IPv4)
		if err != nil {
			return nil, fmt.Errorf("check host configuration: %w", err)
		}
		if len(changes) > 0 {
			updateFields = append(updateFields, fieldHostConfig)
			details = changes
		}
	}
	slices.Sort(updateFields)
	if len(details) > 0 {
		for _, field := range updateFields {
			if field != fieldHostConfig {
				details = append(details, field)
			}
		}
	}
	switch {
	case len(replaceFields) > 0:
		return &ApplyPlan{Action: actionReplace, Fields: replaceFields}, nil
	case len(updateFields) > 0:
		return &ApplyPlan{Action: actionUpdate, Fields: updateFields, Details: details}, nil
	default:
		return &ApplyPlan{Action: actionNoop}, nil
	}
}

// Apply plans and executes convergence. Callers that need to present or
// confirm the plan first should use Plan followed by ApplyPlanned.
func (a *Applier) Apply(ctx context.Context, node config.Node, yes bool) (*ApplyResult, error) {
	plan, err := a.Plan(ctx, node)
	if err != nil {
		return nil, err
	}
	return a.applyPlan(ctx, node, *plan, yes)
}

// ApplyPlanned revalidates a previously presented plan and executes it only if
// live state still produces the same decision. This prevents a confirmation
// for one transition from authorizing a different transition after a race.
func (a *Applier) ApplyPlanned(ctx context.Context, node config.Node, planned ApplyPlan, yes bool) (*ApplyResult, error) {
	current, err := a.Plan(ctx, node)
	if err != nil {
		return nil, err
	}
	if current.Action != planned.Action || !slices.Equal(current.Fields, planned.Fields) || !slices.Equal(current.Details, planned.Details) {
		return nil, fmt.Errorf("node state changed after planning (planned %s fields=%s details=%v, now %s fields=%s details=%v); rerun apply",
			planned.Action, strings.Join(planned.Fields, ","), planned.Details, current.Action, strings.Join(current.Fields, ","), current.Details)
	}
	return a.applyPlan(ctx, node, *current, yes)
}

func (a *Applier) applyPlan(ctx context.Context, node config.Node, current ApplyPlan, yes bool) (*ApplyResult, error) {
	switch current.Action {
	case "delete":
		return a.remove(ctx, node, yes)

	case actionCreate:
		created, err := a.Create(ctx, node)
		if err != nil {
			return nil, err
		}
		return &ApplyResult{Action: actionCreate, CreateResult: *created}, nil

	case actionReplace:
		replaced, err := a.Replace(ctx, node, yes)
		if err != nil {
			return nil, err
		}
		return &ApplyResult{
			Action:             actionReplace,
			Fields:             current.Fields,
			CreateResult:       replaced.CreateResult,
			PreviousProviderID: replaced.PreviousProviderID,
			PreviousPublicIPv4: replaced.PreviousPublicIPv4,
		}, nil

	case actionRecover:
		recovered, err := a.RecoverExisting(ctx, node, yes)
		if err != nil {
			return nil, err
		}
		return &ApplyResult{Action: actionRecover, Fields: current.Fields, CreateResult: *recovered}, nil

	case actionUpdate:
		if containsField(current.Fields, fieldHostConfig) {
			state := backend.State{IPv4: node.Placement.PrimaryIPv4}
			if state.IPv4 == "" {
				state.IPv4 = node.Network.IPv4.Address
			}
			if !a.HostOnly {
				var err error
				state, err = a.Provider.Inspect(ctx, node)
				if err != nil {
					return nil, fmt.Errorf("inspect host address: %w", err)
				}
			}
			if err := a.HostConfig.Apply(ctx, node, state.IPv4); err != nil {
				return nil, fmt.Errorf("apply host configuration: %w", err)
			}
		}
		if containsField(current.Fields, fieldBid) || containsField(current.Fields, fieldFirewall) || hasInfrastructureField(current.Fields) {
			if err := a.Provider.Update(ctx, node); err != nil {
				return nil, fmt.Errorf("update provider: %w", err)
			}
		}
		if containsField(current.Fields, fieldLabels) {
			if err := a.Kube.EnsureLabels(ctx, node.Name, node.Labels); err != nil {
				return nil, fmt.Errorf("update labels: %w", err)
			}
		}
		if containsField(current.Fields, "ciliumIPv6PodCIDR") {
			if err := a.Kube.EnsureNodeAnnotations(ctx, node.Name, map[string]string{
				kube.CiliumIPv6PodCIDRAnnotation: node.CiliumIPv6PodCIDR,
			}); err != nil {
				return nil, fmt.Errorf("update Cilium IPv6 PodCIDR annotation: %w", err)
			}
		}
		return &ApplyResult{Action: actionUpdate, Fields: current.Fields}, nil

	case actionNoop:
		return &ApplyResult{Action: actionNoop}, nil
	default:
		return nil, fmt.Errorf("unsupported apply plan action %q", current.Action)
	}
}

func hasInfrastructureField(fields []string) bool {
	for _, field := range fields {
		if field == fieldIpv6 || strings.HasPrefix(field, "oci_core_") {
			return true
		}
	}
	return false
}

func classifyDrift(node config.Node, state backend.State, kubeLabels map[string]string) (replaceFields, updateFields []string) {
	if drifted(state.Type, node.Placement.ServerType) {
		replaceFields = append(replaceFields, "type")
	}
	if drifted(state.Location, node.Placement.Location) {
		replaceFields = append(replaceFields, "location")
	}
	if drifted(state.Image, node.Image.Name) {
		replaceFields = append(replaceFields, "image")
	}
	if node.Placement.PrimaryIPv4 != "" && drifted(state.IPv4, node.Placement.PrimaryIPv4) {
		replaceFields = append(replaceFields, "primaryIPv4")
	}
	if node.Provider == config.ProviderSpot && drifted(state.BidPrice, node.Placement.BidPrice) {
		updateFields = append(updateFields, fieldBid)
	}
	if node.Provider == config.ProviderHCloud && state.FirewallDrift {
		updateFields = append(updateFields, fieldFirewall)
	}
	if labelsDrifted(kubeLabels, node.Labels) {
		updateFields = append(updateFields, fieldLabels)
	}
	if len(replaceFields) > 0 {
		return replaceFields, nil
	}
	return nil, updateFields
}

func drifted(actual, declared string) bool {
	return actual != "" && declared != "" && actual != declared
}

func labelsDrifted(actual, declared map[string]string) bool {
	if len(declared) == 0 {
		return false
	}
	for key, want := range declared {
		if actual[key] != want {
			return true
		}
	}
	return false
}

func containsField(fields []string, name string) bool {
	for _, field := range fields {
		if field == name {
			return true
		}
	}
	return false
}
