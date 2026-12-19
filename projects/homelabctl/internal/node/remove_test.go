package node

import (
	"context"
	"fmt"
	"testing"

	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

func TestAbsentConvergesWithoutRecreation(t *testing.T) {
	for _, providerExists := range []bool{false, true} {
		for _, nodeExists := range []bool{false, true} {
			t.Run(fmt.Sprintf("provider=%t/node=%t", providerExists, nodeExists), func(t *testing.T) {
				n := cattle()
				n.State = "absent"
				p := &memProvider{state: backend.State{Exists: providerExists}}
				k := &memKube{}
				if nodeExists {
					k.node = readyNodeObj(n.Name, "192.0.2.1", nil)
				}
				e := &memEnroll{}
				a := newApplier(p, e, k)
				drained := false
				a.Drain = func(context.Context, string) error {
					drained = true
					if p.deleted != 0 {
						t.Fatal("deleted before drain")
					}
					return nil
				}
				plan, err := a.Plan(context.Background(), n)
				if err != nil {
					t.Fatal(err)
				}
				want := "delete"
				if !providerExists && !nodeExists {
					want = "noop"
				}
				if plan.Action != want || p.deleted != 0 || k.deleted != 0 || drained {
					t.Fatalf("mutating or incorrect plan: %+v", plan)
				}
				if _, err := a.ApplyPlanned(context.Background(), n, *plan, true); err != nil {
					t.Fatal(err)
				}
				if drained != nodeExists || p.state.Exists || k.node != nil || len(p.created) != 0 || e.prepares != 0 {
					t.Fatalf("unexpected convergence: provider=%+v kube=%+v", p, k)
				}
				result, err := a.Apply(context.Background(), n, true)
				if err != nil || result.Action != "noop" {
					t.Fatalf("retry: %+v %v", result, err)
				}
			})
		}
	}
}

func TestAbsentStopsOnDrainOrProviderFailure(t *testing.T) {
	for _, drainFailure := range []bool{true, false} {
		n := cattle()
		n.State = "absent"
		p := &memProvider{state: backend.State{Exists: true}}
		k := &memKube{node: readyNodeObj(n.Name, "192.0.2.1", nil)}
		a := newApplier(p, &memEnroll{}, k)
		a.Drain = func(context.Context, string) error {
			if drainFailure {
				return fmt.Errorf("PDB blocks drain")
			}
			return nil
		}
		if !drainFailure {
			p.deleteErr = fmt.Errorf("provider unavailable")
		}
		if _, err := a.Apply(context.Background(), n, true); err == nil {
			t.Fatal("expected failure")
		}
		if k.deleted != 0 || (drainFailure && p.deleted != 0) {
			t.Fatal("continued after failed prerequisite")
		}
	}
}

func TestAbsentRejectsPetAndHostOnly(t *testing.T) {
	n := cattle()
	n.State = "absent"
	n.Lifecycle = config.LifecyclePet
	a := &Applier{}
	if _, err := a.Plan(context.Background(), n); err == nil {
		t.Fatal("pet accepted")
	}
	n.Lifecycle = config.LifecycleCattle
	a.HostOnly = true
	if _, err := a.Plan(context.Background(), n); err == nil {
		t.Fatal("host-only accepted")
	}
}

func TestAbsentRequiresConfirmation(t *testing.T) {
	n := cattle()
	n.State = "absent"
	p := &memProvider{state: backend.State{Exists: true}}
	k := &memKube{}
	a := newApplier(p, &memEnroll{}, k)
	if _, err := a.Apply(context.Background(), n, false); err == nil {
		t.Fatal("deletion accepted without confirmation")
	}
	if p.deleted != 0 || k.deleted != 0 {
		t.Fatal("mutated without confirmation")
	}
}

type residualProvider struct {
	*memProvider
	resources []string
	cleaned   int
}

func (p *residualProvider) CleanupResources(_ context.Context, _ config.Node, dryRun bool) ([]string, error) {
	found := append([]string(nil), p.resources...)
	if !dryRun {
		p.cleaned++
		p.resources = nil
	}
	return found, nil
}

type residualCluster struct {
	*memKube
	resources []string
	cleaned   int
}

func (k *residualCluster) CleanupNodeIdentity(_ context.Context, _ string, dryRun bool) ([]string, error) {
	found := append([]string(nil), k.resources...)
	if !dryRun {
		k.cleaned++
		k.resources = nil
	}
	return found, nil
}
func TestAbsentCleansResidualResourcesWithoutServerOrNode(t *testing.T) {
	n := cattle()
	n.State = "absent"
	p := &residualProvider{memProvider: &memProvider{}, resources: []string{"primary-ip/2"}}
	k := &residualCluster{memKube: &memKube{}, resources: []string{"fabrikenrollments/old"}}
	a := newApplier(p.memProvider, &memEnroll{}, k.memKube)
	a.Provider = p
	a.Kube = k
	plan, err := a.Plan(context.Background(), n)
	if err != nil || plan.Action != "delete" || len(plan.Details) != 2 {
		t.Fatalf("plan=%+v err=%v", plan, err)
	}
	if p.cleaned != 0 || k.cleaned != 0 {
		t.Fatal("plan mutated")
	}
	if _, err := a.ApplyPlanned(context.Background(), n, *plan, true); err != nil {
		t.Fatal(err)
	}
	if p.cleaned != 1 || k.cleaned != 1 || p.deleted != 0 || k.deleted != 0 {
		t.Fatal("residual cleanup not isolated")
	}
	result, err := a.Apply(context.Background(), n, true)
	if err != nil || result.Action != "noop" {
		t.Fatalf("retry=%+v %v", result, err)
	}
}
