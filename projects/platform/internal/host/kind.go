package host

import (
	"context"
	"errors"
	"os"
	"sync"

	"github.com/sphr2k/platform/projects/platform/internal/resource"
)

// kind makes the machines of the inventory available to the verbs.
type kind struct{ source *Source }

func NewKind(source *Source) resource.Kind { return &kind{source: source} }

func (k *kind) Info() resource.Info {
	return resource.Info{
		Name: "host", Plural: "hosts", Short: "The machines, inside and outside the cluster",
		Columns:  []string{"ROLE", "STATE", "OS", "KUBERNETES", "ADDRESS"},
		Wide:     []string{"UPDATE WINDOW", "AGENT", "ARCHITECTURE"},
		Artifact: "media", ArtifactShort: "Write the first-boot configuration for the image of openSUSE Leap",
	}
}

func (k *kind) Names() ([]string, error) {
	inventory, err := k.source.Inventory()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, declared := range inventory.Machines() {
		names = append(names, declared.Name)
	}
	return names, nil
}

func (k *kind) Get(ctx context.Context, names []string) ([]resource.Object, error) {
	return k.source.observe(ctx, names, false)
}

func (k *kind) Describe(ctx context.Context, names []string) ([]resource.Object, error) {
	return k.source.observe(ctx, names, true)
}

// Plan compares the machines at the same time. One that cannot be read blocks
// its own plan and keeps the others visible.
func (k *kind) Plan(ctx context.Context, names []string) ([]*resource.Plan, error) {
	inventory, err := k.source.Inventory()
	if err != nil {
		return nil, err
	}
	plans := make([]*resource.Plan, len(names))
	var group sync.WaitGroup
	for i, name := range names {
		plans[i] = &resource.Plan{Name: name}
		group.Go(func() {
			plan := plans[i]
			run, end, err := k.source.Connect(ctx, inventory, name)
			if err != nil {
				plan.Blocked = "no SSH connection: " + err.Error()
				return
			}
			plan.Close = end
			planner := planner{inventory: inventory, root: k.source.Root, run: run, lookup: os.LookupEnv, plan: plan}
			if err := planner.host(ctx, inventory.host(name)); err != nil {
				plan.Blocked = err.Error()
			}
		})
	}
	group.Wait()
	return plans, nil
}

func (k *kind) Export(_ context.Context, names []string, to string) ([]string, error) {
	inventory, err := k.source.Inventory()
	if err != nil {
		return nil, err
	}
	if len(names) != 1 {
		return nil, errors.New("name one host: `platformctl export media NAME`")
	}
	if _, ok := inventory.Hosts.Nodes[names[0]]; !ok {
		return nil, errors.New(names[0] + " is created by OpenTofu and has no installation media")
	}
	directory, err := inventory.exportMedia(k.source.Root, names[0], to)
	return []string{directory}, err
}
