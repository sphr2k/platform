package host

import (
	"context"
	"slices"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/inventory"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
	"github.com/sphr2k/platform/projects/platform/internal/secretref"
)

// k3sPackage is the only package from outside openSUSE.
const (
	k3sPackage    = "k3s-selinux"
	k3sPackageKey = "https://rpm.rancher.io/public.key"
)

// planner compares one machine with the inventory.
type planner struct {
	inventory Inventory
	root      string
	run       remote
	lookup    secretref.Lookup
	plan      *resource.Plan
}

func (p *planner) host(ctx context.Context, declared Declared) error {
	facts, err := readFacts(ctx, p.run)
	if err != nil {
		return err
	}
	if p.plan.Blocked = facts.mismatch(declared, p.inventory.Platform.OS.Version); p.plan.Blocked != "" {
		return nil
	}
	files, err := p.inventory.files(p.root, declared.Name, p.lookup)
	if err != nil {
		return err
	}
	packages, err := p.inventory.packages(p.root, declared.Name)
	if err != nil {
		return err
	}
	missing := slices.DeleteFunc(packages, func(name string) bool { return facts.has("packages", name) })
	// Without the wait, time-sync.target is reached before the clock is right. The Pi has no clock of its own.
	services, stopped := []string{clockWait}, slices.Clone(unwanted)
	if p.inventory.Platform.Updates.Enabled {
		services = append(services, updateTimer)
	}
	members, err := p.node(ctx, declared, facts, files)
	if err != nil {
		return err
	}
	services = append(services, platformUnit)
	// k3s needs the SELinux rules of its package before it creates any file.
	if len(missing) == 0 {
		services = append(services, members...)
		_, other := k3sServices(p.inventory.Hosts.Nodes[declared.Name])
		stopped = append(stopped, other)
	}
	p.units(facts, services, stopped)
	if len(missing) > 0 {
		p.plan.Notes = append(p.plan.Notes, "restart the host after the packages are installed, then apply again")
		// Last, because the new snapshot starts with a copy of /etc.
		p.plan.Change(resource.Change{Target: "packages", Action: resource.Create, Details: missing}, "Install packages into a new snapshot", func(ctx context.Context) error {
			// Rig installs with plain zypper, which cannot write to the read-only system or create a snapshot.
			update := "transactional-update --non-interactive "
			if slices.Contains(missing, k3sPackage) {
				update += "run rpm --import " + k3sPackageKey + " && transactional-update --non-interactive --continue "
			}
			_, err := p.run(ctx, update+"pkg install "+strings.Join(missing, " "), nil)
			return err
		})
	}
	return nil
}

// k3sServices returns the service of this node and the one that must not run next to it.
func k3sServices(n Node) (service, other string) {
	if n.Role == Server {
		return serverUnit, agentUnit
	}
	return agentUnit, serverUnit
}

// node plans the files, storage and programs of k3s. It returns the services of k3s in starting order.
func (p *planner) node(ctx context.Context, declared Declared, facts facts, files []file) ([]string, error) {
	node := p.inventory.Hosts.Nodes[declared.Name]
	if group := node.LVM; group != nil {
		present, err := group.present(ctx, p.run)
		if err != nil {
			return nil, err
		}
		if !present {
			p.plan.Change(resource.Change{Target: "volume group " + group.Name, Action: resource.Create, Details: []string{group.device()}},
				"Create volume group "+group.Name, func(ctx context.Context) error { return group.create(ctx, p.run) })
		}
	}
	service, _ := k3sServices(node)
	services, daemons := []string{service}, []daemon{k3sDaemon(service)}
	if p.inventory.usesDatastore(declared.Name) {
		services = []string{datastoreUnit, service}
		daemons = append(daemons, datastoreDaemon)
	}
	if err := p.files(ctx, files, facts, daemons); err != nil {
		return nil, err
	}
	return services, p.programs(declared, facts)
}

// units plans the services that have to run and those that must not. Rig needs a command each to enable
// and to start a unit, and it cannot confirm that a timer is active. The D-Bus API of systemd can do all
// of it, through go-systemd, but it would be a second channel beside the shell, which the activation of
// files needs anyway, and it would act as ssh.user, without sudo.
func (p *planner) units(facts facts, services, stopped []string) {
	for _, unit := range stopped {
		if !facts.has("enabled", unit) && !facts.has("active", unit) {
			continue
		}
		p.plan.Change(resource.Change{Target: unit, Action: resource.Stop}, "Disable "+unit, func(ctx context.Context) error {
			_, err := p.run(ctx, "systemctl disable --now "+unit, nil)
			return err
		})
	}
	for _, unit := range services {
		if facts.has("active", unit) && facts.has("enabled", unit) {
			continue
		}
		p.plan.Change(resource.Change{Target: unit, Action: resource.Start}, "Start "+unit, func(ctx context.Context) error {
			_, err := p.run(ctx, "systemctl enable --now "+unit+" && systemctl is-active --quiet "+unit, nil)
			return err
		})
	}
}

// programs plans the binaries that do not come from packages.
func (p *planner) programs(declared Declared, facts facts) error {
	agent, err := agentRelease(p.root)
	if err != nil {
		return err
	}
	if live := facts.agent(); strings.TrimPrefix(live, "v") != strings.TrimPrefix(agent.version, "v") {
		change := resource.Change{Target: agentProgram.path, Action: resource.Create, Details: []string{agent.String()}}
		if live != "" {
			change.Action, change.Details = resource.Update, []string{live + " → " + agent.version}
		}
		p.program(change, declared, agentProgram, agent, "systemctl try-restart "+platformUnit)
	}
	first := func(b binary, image inventory.Image, activate string) {
		if !facts.has("programs", b.path) {
			r := b.pinned(image)
			p.program(resource.Change{Target: b.path, Action: resource.Create, Details: []string{r.String()}}, declared, b, r, activate)
		}
	}
	if p.inventory.usesDatastore(declared.Name) {
		first(t4Program, p.inventory.Platform.Datastore.Image, "")
	}
	first(k3sProgram, p.inventory.Platform.Kubernetes.Image, "ln -sf k3s /usr/local/bin/kubectl")
	return nil
}

func (p *planner) program(change resource.Change, declared Declared, b binary, r release, activate string) {
	p.plan.Change(change, "Install "+b.path, func(ctx context.Context) error {
		content, err := b.download(ctx, p.root, declared.Architecture, r)
		if err != nil {
			return err
		}
		return writeFile(ctx, p.run, b.path, 0o755, content, activate)
	})
}
