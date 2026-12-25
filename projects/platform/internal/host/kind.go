package host

import (
	"context"
	"errors"
	"os"
	"sync"

	"github.com/spf13/pflag"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
)

// kind makes the machines of the inventory available to the verbs.
type kind struct {
	source *Source
	media  uint64
}

func NewKind(source *Source) resource.Kind { return &kind{source: source} }

func (k *kind) Info() resource.Info {
	return resource.Info{
		Name: "host", Plural: "hosts", Short: "The Kairos machines, inside and outside the cluster",
		Columns:  []string{"ROLE", "STATE", "RELEASE", "KUBERNETES", "ADDRESS"},
		Wide:     []string{"UPDATE WINDOW", "KAIROS", "AGENT", "MODEL"},
		Artifact: "media", ArtifactShort: "Download verified installation media and write the first-boot configuration",
		ExportFlags: func(flags *pflag.FlagSet) {
			flags.Uint64Var(&k.media, "run", 0, "Reviewed run of the Kairos media workflow")
		},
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

func (k *kind) Export(ctx context.Context, names []string, to string) ([]string, error) {
	inventory, err := k.source.Inventory()
	if err != nil {
		return nil, err
	}
	if len(names) != 1 {
		return nil, errors.New("name one host: `platformctl export media NAME --run ID`")
	}
	node, ok := inventory.Hosts.Nodes[names[0]]
	if !ok {
		return nil, errors.New(names[0] + " is created by OpenTofu and has no installation media")
	}
	if k.media == 0 {
		return nil, errors.New("name the reviewed media workflow run with --run")
	}
	seed, err := inventory.seed(names[0])
	if err != nil {
		return nil, err
	}
	directory, err := exportMedia(ctx, names[0], node, k.media, seed, to)
	return []string{directory}, err
}
