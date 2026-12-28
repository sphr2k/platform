package host

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/inventory"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
	"github.com/sphr2k/platform/projects/platform/internal/secretref"
)

// restartMarker remembers the k3s process that still runs with older flags.
const restartMarker = "/run/platformctl-k3s-restart"

// k3sPackage is the only package from outside openSUSE.
const (
	k3sPackage    = "k3s-selinux"
	k3sPackageKey = "https://rpm.rancher.io/public.key"
)

// edgeRules are the forwarding rules of the edge.
const edgeRules = "/etc/edge-ingress.nft"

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
	if declared.Role == EdgeRole {
		if _, err := p.files(ctx, files, "", false, ""); err != nil {
			return err
		}
		services = append(services, forwarding)
	} else {
		members, err := p.node(ctx, declared, facts, files)
		if err != nil {
			return err
		}
		services = append(services, "platform-agent.service")
		// k3s needs the SELinux rules of its package before it creates any file.
		if len(missing) == 0 {
			services = append(services, members...)
			_, other := k3sServices(p.inventory.Hosts.Nodes[declared.Name])
			stopped = append(stopped, other)
		}
	}
	p.units(facts, services, stopped)
	if len(missing) > 0 {
		p.plan.Notes = append(p.plan.Notes, "restart the host after the packages are installed, then apply again")
		// Last, because the new snapshot starts with a copy of /etc.
		p.plan.Change(resource.Change{Target: "packages", Action: resource.Create, Details: missing}, "Install packages into a new snapshot", func(ctx context.Context) error {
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
		return "k3s.service", "k3s-agent.service"
	}
	return "k3s-agent.service", "k3s.service"
}

// node plans what only a member of the cluster has. It returns the services of k3s in starting order.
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
	running := facts.has("active", service)
	invocation, pending, err := p.invocation(ctx, service)
	if err != nil {
		return nil, err
	}
	restart, err := p.files(ctx, files, service, running, invocation)
	if err != nil {
		return nil, err
	}
	if running && (restart || invocation != "" && pending == invocation) {
		p.plan.Risks = append(p.plan.Risks, service+" keeps its old flags until it is restarted")
	}
	services := []string{service}
	if p.inventory.usesDatastore(declared.Name) {
		services = []string{datastoreUnit, service}
		changed := func(c resource.Change) bool {
			return c.Target == "/etc/systemd/system/"+datastoreUnit && c.Action == resource.Update
		}
		if facts.has("active", datastoreUnit) && slices.ContainsFunc(p.plan.Changes, changed) {
			p.plan.Risks = append(p.plan.Risks, datastoreUnit+" keeps its old flags until it is restarted")
		}
	}
	return services, p.programs(declared, facts)
}

// units plans the services that have to run and those that must not.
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

// files plans the files that differ. It reports whether k3s has to read one of them again.
func (p *planner) files(ctx context.Context, desired []file, service string, running bool, invocation string) (bool, error) {
	paths := make([]string, len(desired))
	for i, f := range desired {
		paths[i] = f.path
	}
	// Private files are not read back. They are missing here on purpose.
	public := slices.DeleteFunc(slices.Clone(paths), func(path string) bool {
		return slices.ContainsFunc(desired, func(f file) bool { return f.path == path && (f.secret || f.seed) })
	})
	current, err := readFiles(ctx, p.run, public)
	if err != nil {
		return false, err
	}
	restart := false
	for _, f := range desired {
		command, note := activation(f.path)
		announce := func() {
			if note != "" && !slices.Contains(p.plan.Notes, note) {
				p.plan.Notes = append(p.plan.Notes, note)
			}
		}
		if f.secret || f.seed {
			planned := len(p.plan.Changes)
			private := secret{path: f.path, value: f.data, missing: f.missing, fixed: f.fixed}
			if f.seed {
				private.value = nil
			}
			err := p.secret(ctx, private, func(ctx context.Context) error { return installSecret(ctx, p.run, f.path, f.data) })
			if err != nil {
				return false, err
			}
			if len(p.plan.Changes) > planned {
				announce()
			}
			continue
		}
		old, exists := current[f.path]
		if exists && bytes.Equal(old, f.data) {
			continue
		}
		change := resource.Change{Target: f.path, Action: resource.Create}
		if exists {
			change.Action, change.Details = resource.Update, resource.DiffText(old, f.data)
		}
		announce()
		again := running && readByK3s(f.path, service)
		restart = restart || again
		p.plan.Change(change, "Write "+f.path, func(ctx context.Context) error {
			if again {
				if _, err := p.run(ctx, "umask 077; cat >"+restartMarker, []byte(invocation)); err != nil {
					return err
				}
			}
			return writeFile(ctx, p.run, f.path, f.mode, f.data, command)
		})
	}
	return restart, nil
}

func readByK3s(path, service string) bool {
	return strings.HasPrefix(path, "/etc/rancher/k3s/") || strings.HasPrefix(path, "/etc/systemd/system/"+service) ||
		strings.HasPrefix(path, "/var/lib/rancher/k3s/agent/etc/containerd/")
}

// activation returns the command that makes a new file effective, or a note
// when only a restart of the host does.
func activation(path string) (command, note string) {
	const units = "/etc/systemd/system/"
	switch {
	case strings.HasPrefix(path, "/etc/ssh/"):
		return "sshd -t && systemctl reload sshd.service", ""
	case strings.HasPrefix(path, units+updateTimer):
		return "systemctl daemon-reload && systemctl try-restart " + updateTimer, ""
	case strings.HasPrefix(path, units+"platform-agent.service"):
		return "systemctl daemon-reload && systemctl try-restart platform-agent.service", ""
	case strings.HasPrefix(path, units):
		return "systemctl daemon-reload", ""
	case path == edgeRules:
		// Invalid rules must not replace the active ones.
		return "nft --check -f \"$dst\"\nif systemctl is-active --quiet " + forwarding + "; then systemctl restart " + forwarding + "; fi", ""
	case strings.HasPrefix(path, "/etc/sysctl.d/"):
		return "systemctl restart systemd-sysctl.service", ""
	case strings.HasPrefix(path, "/etc/modules-load.d/"):
		return "systemctl restart systemd-modules-load.service", ""
	case strings.HasPrefix(path, "/etc/selinux/") && strings.HasSuffix(path, ".cil"):
		return "semodule -i \"$dst\"", ""
	case strings.HasPrefix(path, "/etc/NetworkManager/"), strings.HasPrefix(path, "/etc/systemd/"),
		strings.HasPrefix(path, "/etc/modprobe.d/"), path == "/etc/hostname":
		return "", "changes to the network, systemd, kernel modules and the name apply after a restart of the host"
	default:
		return "", ""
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
		p.program(change, declared, agentProgram, agent, "systemctl try-restart platform-agent.service")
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

// secret is a private file. Its value is missing when keys are not available.
type secret struct {
	path    string
	value   []byte
	missing []string
	// fixed files are never replaced.
	fixed bool
}

// secret plans a missing private file. An existing one is compared and replaced only if it is not fixed.
func (p *planner) secret(ctx context.Context, secret secret, install func(context.Context) error) error {
	state, err := secretState(ctx, p.run, secret.path, secret.value)
	if err != nil {
		return err
	}
	name := path.Base(secret.path)
	switch state {
	case "absent":
		p.plan.Needs = append(p.plan.Needs, secret.missing...)
		p.plan.Change(resource.Change{Target: "private file " + name, Action: resource.Create}, "Install "+name, install)
	case "differs":
		if !secret.fixed {
			p.plan.Change(resource.Change{Target: "private file " + name, Action: resource.Update}, "Replace "+name, func(ctx context.Context) error {
				return writeFile(ctx, p.run, secret.path, 0o600, secret.value, "")
			})
			break
		}
		p.plan.Risks = append(p.plan.Risks, name+" differs from the current secret and needs a separate rotation")
	case "present", "same":
	default:
		return fmt.Errorf("unexpected state of %s", secret.path)
	}
	return nil
}

func (p *planner) invocation(ctx context.Context, service string) (current, marked string, err error) {
	out, err := p.run(ctx, "systemctl show -p InvocationID --value "+service+"; if test -f "+restartMarker+"; then cat "+restartMarker+"; fi", nil)
	current, marked, _ = strings.Cut(out, "\n")
	return current, marked, err
}
