package host

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sync"

	"github.com/spf13/pflag"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
)

// kind makes the machines of the inventory available to the verbs.
type kind struct {
	source *Source
	// address replaces the way to a host, for example with the local end of a port forwarding.
	address netip.AddrPort
}

func NewKind(source *Source) resource.Kind { return &kind{source: source} }

func (k *kind) Info() resource.Info {
	return resource.Info{
		Name: "host", Plural: "hosts", Short: "The machines, inside and outside the cluster",
		Columns:  []string{"ROLE", "STATE", "OS", "KUBERNETES", "ADDRESS"},
		Wide:     []string{"UPDATE WINDOW", "AGENT", "ARCHITECTURE"},
		Artifact: "media", ArtifactShort: "Write a disk image of openSUSE Leap with the first-boot configuration",
		PlanFlags: func(flags *pflag.FlagSet) {
			flags.TextVar(&k.address, "address", netip.AddrPort{}, "Connect to one host at this IP:PORT, for example a forwarded port before its tunnel exists")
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
	connect := func(name string) (remote, func() error, error) { return k.source.Connect(ctx, inventory, name) }
	if k.address.IsValid() {
		if len(names) != 1 {
			return nil, errors.New("name one host with --address")
		}
		connect = func(name string) (remote, func() error, error) {
			declared := inventory.host(name)
			declared.Address, declared.port = k.address.Addr().String(), int(k.address.Port())
			return k.source.connect(ctx, declared, nil)
		}
	}
	plans := make([]*resource.Plan, len(names))
	var group sync.WaitGroup
	for i, name := range names {
		plans[i] = &resource.Plan{Name: name}
		group.Go(func() {
			plan := plans[i]
			run, end, err := connect(name)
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
		return nil, errors.New("name one host: `platformctl export media NAME`")
	}
	image, err := inventory.exportMedia(ctx, k.source.Root, names[0], to)
	return []string{image}, err
}
