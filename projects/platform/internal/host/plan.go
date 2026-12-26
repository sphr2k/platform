package host

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/hostupdate"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
	"github.com/sphr2k/platform/projects/platform/internal/secretref"
)

// restartMarker remembers the k3s process that still runs with older flags.
const restartMarker = "/run/platformctl-k3s-restart"

// k3sPackageKey signs k3s-selinux, the only package from outside openSUSE.
const k3sPackageKey = "https://rpm.rancher.io/public.key"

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
	if declared.Role == EdgeRole {
		return p.edge(ctx)
	}
	return p.node(ctx, declared, facts)
}

func (p *planner) node(ctx context.Context, declared Declared, facts facts) error {
	node, name := p.inventory.Hosts.Nodes[declared.Name], declared.Name
	files, err := p.inventory.files(p.root, name, p.lookup)
	if err != nil {
		return err
	}
	packages, err := p.inventory.packages(p.root, name)
	if err != nil {
		return err
	}
	if group := node.LVM; group != nil {
		present, err := group.present(ctx, p.run)
		if err != nil {
			return err
		}
		if !present {
			p.plan.Change(resource.Change{Target: "volume group " + group.Name, Action: resource.Create, Details: []string{group.device()}},
				"Create volume group "+group.Name, func(ctx context.Context) error { return group.create(ctx, p.run) })
		}
	}
	service := "k3s.service"
	if node.Role == "agent" {
		service = "k3s-agent.service"
	}
	running := facts.has("active", service)
	invocation, pending, err := p.invocation(ctx, service)
	if err != nil {
		return err
	}
	restart, err := p.files(ctx, files, service, running, invocation)
	if err != nil {
		return err
	}
	if running && (restart || invocation != "" && pending == invocation) {
		p.plan.Risks = append(p.plan.Risks, service+" keeps its old flags until it is restarted")
	}
	if err := p.programs(declared, facts); err != nil {
		return err
	}
	for _, unit := range unwanted {
		if !facts.has("enabled", unit) && !facts.has("active", unit) {
			continue
		}
		p.plan.Change(resource.Change{Target: unit, Action: resource.Stop}, "Disable "+unit, func(ctx context.Context) error {
			_, err := p.run(ctx, "systemctl disable --now "+unit, nil)
			return err
		})
	}
	// Without the wait, time-sync.target is reached before the clock is right. The Pi has no clock of its own.
	services := []string{clockWait, "platform-agent.service"}
	if p.inventory.Platform.Updates.Enabled {
		services = append(services, updateTimer)
	}
	missing := slices.DeleteFunc(packages, func(name string) bool { return facts.has("packages", name) })
	if len(missing) == 0 {
		services = append(services, service)
	} else {
		// k3s needs the SELinux rules of its package before it creates any file.
		p.plan.Notes = append(p.plan.Notes, "restart the host after the packages are installed, then apply again")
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
	if len(missing) > 0 {
		// Last, because the new snapshot starts with a copy of /etc.
		p.plan.Change(resource.Change{Target: "packages", Action: resource.Create, Details: missing}, "Install packages into a new snapshot", func(ctx context.Context) error {
			_, err := p.run(ctx, "transactional-update --non-interactive run rpm --import "+k3sPackageKey+
				" && transactional-update --non-interactive --continue pkg install "+strings.Join(missing, " "), nil)
			return err
		})
	}
	return nil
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
		if f.secret || f.seed {
			private := secret{path: f.path, value: f.data, missing: f.missing}
			if f.seed {
				private.value = nil
			}
			err := p.secret(ctx, private, func(ctx context.Context) error { return installSecret(ctx, p.run, f.path, f.data) })
			if err != nil {
				return false, err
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
		command, note := activation(f.path)
		if note != "" && !slices.Contains(p.plan.Notes, note) {
			p.plan.Notes = append(p.plan.Notes, note)
		}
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
	agent, err := agentProgram.release(p.root)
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
	if facts.has("programs", k3sProgram.path) {
		return nil
	}
	k3s, err := k3sProgram.release(p.root)
	if err != nil {
		return err
	}
	p.program(resource.Change{Target: k3sProgram.path, Action: resource.Create, Details: []string{k3s.String()}}, declared, k3sProgram, k3s, "ln -sf k3s /usr/local/bin/kubectl")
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
}

// secret plans a missing private file. An existing one is compared, never replaced.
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

// stages plans the OEM stages that differ and returns their names.
func (p *planner) stages(ctx context.Context, desired []stage) (map[string]bool, error) {
	paths := make([]string, len(desired))
	for i, stage := range desired {
		paths[i] = "/oem/" + stage.name
	}
	current, err := readFiles(ctx, p.run, paths)
	if err != nil {
		return nil, err
	}
	changed := map[string]bool{}
	for i, stage := range desired {
		old, exists := current[paths[i]]
		if exists && bytes.Equal(old, stage.data) {
			continue
		}
		changed[stage.name] = true
		change := resource.Change{Target: "OEM stage " + stage.name, Action: resource.Create}
		if exists {
			change.Action, change.Details = resource.Update, resource.DiffYAML(old, stage.data)
			if len(change.Details) == 0 {
				change.Details = []string{"only comments or formatting differ"}
			}
		}
		p.activate(change, stage)
	}
	return changed, nil
}

func (p *planner) activate(change resource.Change, stage stage) {
	p.plan.Change(change, "Activate "+stage.name, func(ctx context.Context) error {
		return activateStage(ctx, p.run, "/oem/"+stage.name, stage.data)
	})
}

const (
	edgeKeyDir  = "/usr/local/ingress-wireguard"
	edgeKeyPath = edgeKeyDir + "/wg-ingress.key"
	edgeRules   = "/etc/edge-ingress.nft"
	nft         = "/usr/sbin/nft"
)

func (p *planner) edge(ctx context.Context) error {
	edge := p.inventory.Edge
	stages, rules, err := p.inventory.edgeFiles(p.root, nft)
	if err != nil {
		return err
	}
	if _, err := p.run(ctx, nft+" --check -f -", rules); err != nil {
		p.plan.Blocked = "the forwarding rules are invalid: " + err.Error()
		return nil
	}
	key := secret{path: edgeKeyPath}
	value, err := p.inventory.Secrets.Providers.Resolve(edge.Key, p.lookup)
	var missing secretref.MissingError
	switch {
	case errors.As(err, &missing):
		key.missing = []string{missing.Key}
	case err != nil:
		return err
	case !wireguardKey(string(value)):
		return errors.New("invalid WireGuard key")
	default:
		key.value = append(value, '\n')
	}
	err = p.secret(ctx, key, func(ctx context.Context) error {
		if _, err := p.run(ctx, "install -d -m 0750 -g systemd-network "+edgeKeyDir, nil); err != nil {
			return err
		}
		if err := installSecret(ctx, p.run, edgeKeyPath, key.value); err != nil {
			return err
		}
		_, err := p.run(ctx, "chgrp systemd-network "+edgeKeyPath+" && chmod 0640 "+edgeKeyPath, nil)
		return err
	})
	if err != nil {
		return err
	}
	changed, err := p.stages(ctx, stages)
	if err != nil {
		return err
	}
	live, err := readFiles(ctx, p.run, []string{edgeRules})
	if err != nil {
		return err
	}
	if !changed["90-ingress.yaml"] && !bytes.Equal(live[edgeRules], rules) {
		for _, stage := range stages {
			if stage.name == "90-ingress.yaml" {
				p.activate(resource.Change{Target: "OEM stage " + stage.name, Action: resource.Update, Details: []string{"the active forwarding rules differ"}}, stage)
			}
		}
	}
	if len(p.plan.Steps) > 0 {
		p.plan.Risks = append(p.plan.Risks, "public access can drop for a moment")
		p.plan.Steps = append(p.plan.Steps, resource.Step{Name: "Check tunnel and forwarding", Run: func(ctx context.Context) error {
			_, err := p.run(ctx, "systemctl is-active --quiet edge-ingress.service && "+nft+" list table ip wg_ingress >/dev/null && systemctl is-active --quiet systemd-networkd.service && grep -qFx PublicKey="+edge.OCI.Peer+" /etc/systemd/network/80-wg-ingress.netdev && ip -4 -o addr show dev wg-ingress | grep -qF \" "+edge.OCI.Address+"/30 \"", nil)
			return err
		}})
	}
	return nil
}

// approved finds the newest release that the edge may install.
func approved(ctx context.Context, edge *Edge) (hostupdate.Release, error) {
	return hostupdate.Latest(ctx, edge.Image, edge.OS.Version)
}
