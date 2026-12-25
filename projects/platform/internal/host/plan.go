package host

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/hostupdate"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
	"github.com/sphr2k/platform/projects/platform/internal/secretref"
)

// restartMarker remembers the k3s process that still runs with older flags.
const restartMarker = "/run/platformctl-k3s-restart"

var clusterImage = regexp.MustCompile(`^ghcr\.io/sphr2k/platform/kairos-k3s(-rpi4)?@sha256:[a-f0-9]{64}$`)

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
	if p.plan.Blocked = facts.mismatch(declared); p.plan.Blocked != "" {
		return nil
	}
	if declared.Role == EdgeRole {
		return p.edge(ctx)
	}
	return p.node(ctx, declared, facts)
}

func (p *planner) node(ctx context.Context, declared Declared, facts facts) error {
	node, name := p.inventory.Hosts.Nodes[declared.Name], declared.Name
	stages, err := p.inventory.files(p.root, name)
	if err != nil {
		return err
	}
	topology, live, err := p.inventory.topology(name, stages)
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
	secrets, err := p.inventory.private(node, p.lookup)
	if err != nil {
		return err
	}
	for _, secret := range secrets {
		err := p.secret(ctx, secret, func(ctx context.Context) error { return installSecret(ctx, p.run, secret.path, secret.value) })
		if err != nil {
			return err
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
	restart := running && invocation != "" && pending == invocation
	if err := p.topology(ctx, topology, live, facts); err != nil {
		return err
	}
	changed, err := p.stages(ctx, stages, func(ctx context.Context, stage file) error {
		if stage.name != "90-k3s.yaml" || !running {
			return nil
		}
		_, err := p.run(ctx, "umask 077; cat >"+restartMarker, []byte(invocation))
		return err
	})
	if err != nil {
		return err
	}
	if running && changed["90-k3s.yaml"] {
		restart = true
	}
	if restart {
		p.plan.Risks = append(p.plan.Risks, service+" keeps its old flags until it is restarted")
	}
	if !running {
		p.plan.Change(resource.Change{Target: service, Action: resource.Start}, "Start "+service, func(ctx context.Context) error {
			_, err := p.run(ctx, "systemctl start "+service+" && systemctl is-active --quiet "+service, nil)
			return err
		})
	}
	return p.journal(node, facts, running)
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
func (p *planner) stages(ctx context.Context, desired []file, before func(context.Context, file) error) (map[string]bool, error) {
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
		p.activate(change, stage, before)
	}
	return changed, nil
}

func (p *planner) activate(change resource.Change, stage file, before func(context.Context, file) error) {
	p.plan.Change(change, "Activate "+stage.name, func(ctx context.Context) error {
		if before != nil {
			if err := before(ctx, stage); err != nil {
				return err
			}
		}
		return activateStage(ctx, p.run, "/oem/"+stage.name, stage.data)
	})
}

// topology compares the live file too, because another tool can replace it.
func (p *planner) topology(ctx context.Context, stage file, content []byte, facts facts) error {
	changed, err := p.stages(ctx, []file{stage}, nil)
	if err != nil || changed[stage.name] {
		return err
	}
	if live := facts[topologyPath]; live != string(content) {
		p.activate(resource.Change{Target: "OEM stage " + stage.name, Action: resource.Update, Details: resource.DiffYAML([]byte(live), content)}, stage, nil)
	}
	return nil
}

// journal starts the update journal of a new host. The agent on the host
// verifies the signed release and the health of the Node first.
func (p *planner) journal(node Node, facts facts, running bool) error {
	if _, exists := facts[updateState+"state.json"]; exists {
		return nil
	}
	if !clusterImage.MatchString(node.Image) || strings.Contains(node.Image, "-rpi4@") != (node.Model == "rpi4") {
		return errors.New("the image of the inventory does not fit the model")
	}
	if !running {
		p.plan.Notes = append(p.plan.Notes, "the update journal follows with the next apply, once the Node is ready")
		return nil
	}
	p.plan.Change(resource.Change{Target: "update journal", Action: resource.Create, Details: []string{"installed release: " + node.Image}},
		"Start the update journal", func(ctx context.Context) error {
			_, err := p.run(ctx, agentBinary+" server-update initialize "+node.Image, nil)
			return err
		})
	return nil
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
	changed, err := p.stages(ctx, stages, nil)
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
				p.activate(resource.Change{Target: "OEM stage " + stage.name, Action: resource.Update, Details: []string{"the active forwarding rules differ"}}, stage, nil)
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

// approved finds the newest release that a host may install.
func approved(ctx context.Context, inventory Inventory, image string) (hostupdate.Release, error) {
	return hostupdate.Latest(ctx, image, inventory.Platform.OS.Version)
}
