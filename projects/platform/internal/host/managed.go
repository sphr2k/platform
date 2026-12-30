package host

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/resource"
)

// daemon is a service that reads its files only when it starts. platformctl
// never restarts one, so the plan says when a running one is out of date.
type daemon struct {
	unit string
	// reads lists the prefixes of its files.
	reads []string
}

func k3sDaemon(unit string) daemon {
	return daemon{unit, []string{"/etc/rancher/k3s/", "/var/lib/rancher/k3s/agent/etc/containerd/", systemdUnits + unit}}
}

var datastoreDaemon = daemon{datastoreUnit, []string{"/etc/t4/", systemdUnits + datastoreUnit}}

// marker remembers the process that still runs with older files.
func (d daemon) marker() string { return "/run/platformctl-restart-" + d.unit }

func (d daemon) uses(path string) bool {
	return slices.ContainsFunc(d.reads, func(prefix string) bool { return strings.HasPrefix(path, prefix) })
}

// process is a daemon that runs now.
type process struct {
	daemon
	invocation string
	outdated   bool
}

// processes asks systemd for the invocation of every running daemon. Rig does not report it. The D-Bus
// API of systemd does, through go-systemd, but it would be a second channel beside the shell, which reads
// the marker in the same command, and it would act as ssh.user, without sudo.
func (p *planner) processes(ctx context.Context, facts facts, daemons []daemon) ([]process, error) {
	var result []process
	for _, d := range daemons {
		if !facts.has("active", d.unit) {
			continue
		}
		out, err := p.run(ctx, "systemctl show -p InvocationID --value "+d.unit+"; if test -f "+d.marker()+"; then cat "+d.marker()+"; fi", nil)
		if err != nil {
			return nil, err
		}
		invocation, marked, _ := strings.Cut(out, "\n")
		result = append(result, process{d, invocation, invocation != "" && marked == invocation})
	}
	return result, nil
}

// files plans every managed file that differs, together with what makes it effective.
func (p *planner) files(ctx context.Context, desired []file, facts facts, daemons []daemon) error {
	var public []string
	for _, f := range desired {
		// Private files are not read back.
		if !f.private() {
			public = append(public, f.path)
		}
	}
	current, err := readFiles(ctx, p.run, public)
	if err != nil {
		return err
	}
	running, err := p.processes(ctx, facts, daemons)
	if err != nil {
		return err
	}
	for _, f := range desired {
		var change *resource.Change
		if f.private() {
			change, err = p.comparePrivate(ctx, f)
		} else {
			change = compare(f, current)
		}
		if err != nil {
			return err
		}
		if change == nil {
			continue
		}
		command, note := activation(f.path)
		if note != "" && !slices.Contains(p.plan.Notes, note) {
			p.plan.Notes = append(p.plan.Notes, note)
		}
		var affected []process
		for i := range running {
			if running[i].uses(f.path) {
				running[i].outdated = true
				affected = append(affected, running[i])
			}
		}
		create := change.Action == resource.Create
		p.plan.Change(*change, "Write "+f.path, func(ctx context.Context) error {
			for _, d := range affected {
				if _, err := p.run(ctx, "umask 077; cat >"+d.marker(), []byte(d.invocation)); err != nil {
					return err
				}
			}
			if f.private() && create {
				return installSecret(ctx, p.run, f.path, f.data, command)
			}
			return writeFile(ctx, p.run, f.path, f.mode, f.data, command)
		})
	}
	for _, d := range running {
		if d.outdated {
			p.plan.Risks = append(p.plan.Risks, d.unit+" keeps its old flags until it is restarted")
		}
	}
	return nil
}

func compare(f file, current map[string][]byte) *resource.Change {
	old, exists := current[f.path]
	switch {
	case !exists:
		return &resource.Change{Target: f.path, Action: resource.Create}
	case bytes.Equal(old, f.data):
		return nil
	default:
		return &resource.Change{Target: f.path, Action: resource.Update, Details: resource.DiffText(old, f.data)}
	}
}

// comparePrivate compares a file on the host, so its content never leaves it.
// An existing file is replaced only if this keeps its protected secrets.
func (p *planner) comparePrivate(ctx context.Context, f file) (*resource.Change, error) {
	value := f.data
	if f.seed {
		value = nil
	}
	state, err := secretState(ctx, p.run, f.path, value)
	if err != nil {
		return nil, err
	}
	name := path.Base(f.path)
	change := resource.Change{Target: "private file " + name}
	switch state {
	case "absent":
		p.plan.Needs = append(p.plan.Needs, f.missing...)
		change.Action = resource.Create
		return &change, nil
	case "differs":
		for _, secret := range f.protected {
			kept, err := containsSecret(ctx, p.run, f.path, secret)
			if err != nil {
				return nil, err
			}
			if !kept {
				p.plan.Risks = append(p.plan.Risks, name+" differs from the current secret and needs a separate rotation")
				return nil, nil
			}
		}
		change.Action = resource.Update
		if len(f.protected) > 0 {
			change.Details = []string{"its secret stays the same"}
		}
		return &change, nil
	case "present", "same":
		return nil, nil
	default:
		return nil, fmt.Errorf("unexpected state of %s", f.path)
	}
}

const systemdUnits = "/etc/systemd/system/"

// activation returns the command that makes a new file effective, or a note
// when only a restart of the host does. It is part of the command that replaces
// the file, so no lost connection comes between the two. Rig can reload systemd
// and restart a unit. It cannot reload or try-restart a unit, check the
// configuration of sshd or load an SELinux module.
func activation(path string) (command, note string) {
	switch {
	case strings.HasPrefix(path, "/etc/ssh/"):
		return "sshd -t && systemctl reload sshd.service", ""
	case strings.HasPrefix(path, "/etc/keepalived/"):
		// Its package may follow later, and k3s starts it.
		return "if systemctl is-active --quiet keepalived.service; then systemctl reload keepalived.service; fi", ""
	case strings.HasPrefix(path, systemdUnits+updateTimer):
		return "systemctl daemon-reload && systemctl try-restart " + updateTimer, ""
	case strings.HasPrefix(path, systemdUnits+platformUnit):
		return "systemctl daemon-reload && systemctl try-restart " + platformUnit, ""
	case strings.HasPrefix(path, systemdUnits):
		return "systemctl daemon-reload", ""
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
