package orchestrator_test

import (
	"context"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/orchestrator"
)

type fakeBackend struct {
	exists         bool
	createCalls    int
	bootstrapCalls int
	deleteCalls    int
	verifyCalls    int
}

func (f *fakeBackend) Inspect(context.Context, config.Node) (backend.State, error) {
	return backend.State{Exists: f.exists, Name: "test"}, nil
}

func (f *fakeBackend) Create(context.Context, config.Node, string) (backend.CreateResult, error) {
	f.createCalls++
	f.exists = true
	return backend.CreateResult{ProviderID: "test-id", PublicIPv4: "1.2.3.4"}, nil
}

func (f *fakeBackend) BootstrapExisting(context.Context, config.Node, string) (backend.CreateResult, error) {
	f.bootstrapCalls++
	return backend.CreateResult{ProviderID: "replacement-id", PublicIPv4: "1.2.3.5"}, nil
}

func (f *fakeBackend) Update(context.Context, config.Node) error {
	return nil
}

func (f *fakeBackend) Delete(context.Context, config.Node) error {
	f.deleteCalls++
	f.exists = false
	return nil
}

func (f *fakeBackend) Verify(context.Context, config.Node) error {
	f.verifyCalls++
	return nil
}

func TestCreateCreatesOnlyMissingCattle(t *testing.T) {
	fake := &fakeBackend{}
	o := orchestrator.New(map[config.Provider]backend.Backend{config.ProviderHCloud: fake})
	node := config.Node{Name: "cloud-1", Provider: config.ProviderHCloud, Lifecycle: config.LifecycleCattle}

	_, err := o.Create(context.Background(), node, "cloud-init")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if fake.createCalls != 1 || fake.verifyCalls != 1 {
		t.Fatalf("calls create=%d verify=%d", fake.createCalls, fake.verifyCalls)
	}

	_, err = o.Create(context.Background(), node, "cloud-init")
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("second Create() error = %v", err)
	}
}

func TestCreateRejectsPet(t *testing.T) {
	fake := &fakeBackend{}
	o := orchestrator.New(map[config.Provider]backend.Backend{config.ProviderESXi: fake})
	node := config.Node{Name: "pet-1", Provider: config.ProviderESXi, Lifecycle: config.LifecyclePet}

	_, err := o.Create(context.Background(), node, "cloud-init")
	if err == nil || !strings.Contains(err.Error(), "pet") {
		t.Fatalf("Create() error = %v", err)
	}
	if fake.createCalls != 0 {
		t.Fatalf("backend mutated pet: create=%d", fake.createCalls)
	}
}

func TestBootstrapExistingForwardsOptionalProviderCapability(t *testing.T) {
	fake := &fakeBackend{exists: true}
	o := orchestrator.New(map[config.Provider]backend.Backend{config.ProviderSpot: fake})
	node := config.Node{Name: "spot-1", Provider: config.ProviderSpot, Lifecycle: config.LifecycleCattle}

	result, err := o.BootstrapExisting(context.Background(), node, "cloud-init")
	if err != nil {
		t.Fatalf("BootstrapExisting() error = %v", err)
	}
	if fake.bootstrapCalls != 1 {
		t.Fatalf("bootstrap calls = %d, want 1", fake.bootstrapCalls)
	}
	if result.ProviderID != "replacement-id" || result.PublicIPv4 != "1.2.3.5" {
		t.Fatalf("result = %+v", result)
	}
}

func TestDeleteRemovesExistingNode(t *testing.T) {
	fake := &fakeBackend{exists: true}
	o := orchestrator.New(map[config.Provider]backend.Backend{config.ProviderHCloud: fake})
	node := config.Node{Name: "cloud-1", Provider: config.ProviderHCloud, Lifecycle: config.LifecycleCattle}

	err := o.Delete(context.Background(), node)
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if fake.deleteCalls != 1 {
		t.Fatalf("delete calls = %d, want 1", fake.deleteCalls)
	}
}

func TestDeleteOnMissingNode(t *testing.T) {
	fake := &fakeBackend{exists: false}
	o := orchestrator.New(map[config.Provider]backend.Backend{config.ProviderHCloud: fake})
	node := config.Node{Name: "cloud-1", Provider: config.ProviderHCloud, Lifecycle: config.LifecycleCattle}

	// Delete on missing node delegates to backend; behavior depends on backend
	err := o.Delete(context.Background(), node)
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
}
