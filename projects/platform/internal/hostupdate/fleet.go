package hostupdate

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/sphr2k/platform/projects/platform/internal/inventory"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Topology is generated from the private inventory. Models choose artifacts,
// roles choose privileges and sequencing.
type Topology struct {
	KairosMinor                                   string
	Updates                                       inventory.Updates
	Name, Role, Model, Server, ServerModel, Minor string
	Workers                                       map[string]string
	SetupWithoutRestore                           bool
}

var nodeName = regexp.MustCompile("^[a-z][a-z0-9-]{0,61}[a-z0-9]$")

func (t Topology) valid() bool {
	if !ValidMinor(t.Minor) || !nodeName.MatchString(t.Name) || !nodeName.MatchString(t.Server) || !modelOK(t.Model) || !modelOK(t.ServerModel) {
		return false
	}
	for n, m := range t.Workers {
		if !nodeName.MatchString(n) || n == t.Server || !modelOK(m) {
			return false
		}
	}
	return t.Role == "server" && t.Name == t.Server && t.Model == t.ServerModel || t.Role == "agent" && t.Name != t.Server
}
func modelOK(m string) bool { return m == "generic" || m == "rpi4" }
func matchesModel(ref, m string) bool {
	return image.MatchString(ref) && modelOK(m) && strings.Contains(ref, "-rpi4@") == (m == "rpi4")
}

const prefix = "updates.sphr2k.io/"

type nodeInfo struct {
	Metadata struct {
		UID, ResourceVersion string
		Labels, Annotations  map[string]string
	}
	Spec   struct{ Unschedulable bool }
	Status struct {
		NodeInfo   struct{ BootID, KubeletVersion string }
		Conditions []struct{ Type, Status string }
	}
}

func (n nodeInfo) ready() bool {
	if n.Metadata.UID == "" || !bootID.MatchString(n.Status.NodeInfo.BootID) || n.Status.NodeInfo.KubeletVersion == "" {
		return false
	}
	for _, c := range n.Status.Conditions {
		if c.Type == "Ready" {
			return c.Status == "True"
		}
	}
	return false
}

type confirmation struct {
	Release            Release
	UID, Boot, Version string
}

func (n nodeInfo) proof(r Release) confirmation {
	return confirmation{r, n.Metadata.UID, n.Status.NodeInfo.BootID, n.Status.NodeInfo.KubeletVersion}
}
func (n nodeInfo) confirmed(r Release) bool {
	var c confirmation
	return n.ready() && json.Unmarshal([]byte(n.Metadata.Annotations[prefix+"confirmed"]), &c) == nil && c == n.proof(r)
}

type permit struct {
	Server    confirmation
	Worker    Release
	UID, Boot string
	Until     time.Time
}

func (p permit) allows(cp, w nodeInfo, server, worker Release, now time.Time) bool {
	return cp.confirmed(server) && p.Server == cp.proof(server) && p.Worker == worker && worker.Sequence == server.Sequence && w.ready() && w.Spec.Unschedulable && w.Metadata.Labels[ownerKey] == p.Boot && p.UID == w.Metadata.UID && p.Boot == w.Status.NodeInfo.BootID && now.Before(p.Until) && p.Until.Sub(now) <= time.Hour
}
func (t Topology) kubectl(ctx context.Context, args ...string) ([]byte, error) {
	a := []string{"kubectl", "--request-timeout=30s"}
	if t.Role == "agent" {
		a = append(a, "--kubeconfig=/var/lib/rancher/k3s/agent/kubelet.kubeconfig")
	}
	return exec.CommandContext(ctx, "k3s", append(a, args...)...).Output()
}
func (t Topology) node(ctx context.Context, id string) (nodeInfo, error) {
	var n nodeInfo
	b, e := t.kubectl(ctx, "get", "node", id, "-o", "json")
	if e != nil || json.Unmarshal(b, &n) != nil || n.Metadata.ResourceVersion == "" {
		return n, blocked
	}
	return n, nil
}
func encoded(v any) string { b, _ := json.Marshal(v); return string(b) }
func (t Topology) annotate(ctx context.Context, n nodeInfo, key, value string) error {
	_, e := t.kubectl(ctx, "annotate", "node", t.Name, "--overwrite", "--resource-version="+n.Metadata.ResourceVersion, prefix+key+"="+value)
	return e
}
func (t Topology) healthy(ctx context.Context, boot string) error {
	if t.Role == "server" {
		if err := healthyServer(ctx, boot); err != nil {
			return err
		}
	} else if exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "k3s-agent.service").Run() != nil {
		return blocked
	}
	n, e := t.node(ctx, t.Name)
	if e != nil || !n.ready() || n.Status.NodeInfo.BootID != boot {
		return blocked
	}
	return nil
}
func (t Topology) publish(ctx context.Context, r Release) error {
	n, e := t.node(ctx, t.Name)
	if e != nil || !n.ready() || n.Status.NodeInfo.BootID != readValue("/proc/sys/kernel/random/boot_id") {
		return blocked
	}
	if n.confirmed(r) {
		return nil
	}
	return t.annotate(ctx, n, "confirmed", encoded(n.proof(r)))
}
func pair(ctx context.Context) (map[string]Release, error) {
	a, e := Discover(ctx, "generic")
	if e != nil {
		return nil, e
	}
	b, e := Discover(ctx, "rpi4")
	if e != nil {
		return nil, e
	}
	if a.Sequence != b.Sequence || a.Sequence == 0 || a.Source != b.Source || a.ApprovalRun != b.ApprovalRun || a.ApprovalRun == "" {
		return nil, fmt.Errorf("no complete approval pair")
	}
	return map[string]Release{"generic": a, "rpi4": b}, nil
}

func (t Topology) workerGate(ctx context.Context, server, worker Release) error {
	cp, e := t.node(ctx, t.Server)
	if e != nil {
		return e
	}
	w, e := t.node(ctx, t.Name)
	if e != nil {
		return e
	}
	var p permit
	if !t.Updates.Window.Contains(time.Now(), false) || w.Status.NodeInfo.BootID != readValue("/proc/sys/kernel/random/boot_id") || json.Unmarshal([]byte(cp.Metadata.Annotations[prefix+"permit"]), &p) != nil || !p.allows(cp, w, server, worker, time.Now()) {
		return blocked
	}
	return nil
}
func (t Topology) request(ctx context.Context, server, worker Release) error {
	cp, e := t.node(ctx, t.Server)
	if e != nil || !cp.confirmed(server) {
		return blocked
	}
	w, e := t.node(ctx, t.Name)
	if e != nil || !w.ready() || w.Spec.Unschedulable {
		return blocked
	}
	return t.annotate(ctx, w, "request", encoded(w.proof(worker)))
}

const ownerKey = "updates.node-restriction.kubernetes.io/cordon"

func (t Topology) cordon(ctx context.Context, id string, n nodeInfo, on bool) error {
	var mark any
	if on {
		mark = n.Status.NodeInfo.BootID
	}
	patch := map[string]any{"metadata": map[string]any{"resourceVersion": n.Metadata.ResourceVersion, "labels": map[string]any{ownerKey: mark}}, "spec": map[string]bool{"unschedulable": on}}
	_, e := t.kubectl(ctx, "patch", "node", id, "--type=merge", "-p", encoded(patch))
	return e
}
func (t Topology) network(ctx context.Context) error {
	_, e := t.kubectl(ctx, "-n", "kube-system", "rollout", "status", "daemonset/cilium", "--timeout=15s")
	return e
}

func (t Topology) drainArgs(id string) []string {
	args := []string{"drain", id, "--ignore-daemonsets", "--delete-emptydir-data", "--timeout=4m"}
	// A sole worker cannot reschedule worker-only replicas during maintenance.
	if len(t.Workers) == 1 {
		args = append(args, "--disable-eviction")
	}
	return args
}

// Never uncordon a node for which the updater did not acquire the cordon.
func (t Topology) coordinate(ctx context.Context, installed Release, targets map[string]Release) error {
	cp, e := t.node(ctx, t.Name)
	if e != nil || !cp.confirmed(installed) || installed != targets[t.Model] || t.network(ctx) != nil {
		return blocked
	}
	raw := cp.Metadata.Annotations[prefix+"permit"]
	var grant permit
	if raw != "" && json.Unmarshal([]byte(raw), &grant) != nil {
		return blocked
	}
	for id, m := range t.Workers {
		n, e := t.node(ctx, id)
		if e != nil {
			return e
		}
		if grant.UID != "" {
			if n.Metadata.UID != grant.UID {
				continue
			}
			if grant.Server != cp.proof(installed) || grant.Worker != targets[m] || !n.confirmed(grant.Worker) || n.Status.NodeInfo.BootID == grant.Boot || n.Status.NodeInfo.KubeletVersion != cp.Status.NodeInfo.KubeletVersion {
				return blocked
			}
			if n.Spec.Unschedulable {
				if n.Metadata.Labels[ownerKey] != grant.Boot {
					return blocked
				}
				if e = t.cordon(ctx, id, n, false); e != nil {
					return e
				}
			}
			return t.annotate(ctx, cp, "permit", "")
		}
		if n.Metadata.Labels[ownerKey] != "" {
			return blocked
		}
	}
	if grant.UID != "" {
		return blocked
	}
	if !t.Updates.Window.Contains(time.Now(), false) {
		return nil
	}
	for id, m := range t.Workers {
		n, e := t.node(ctx, id)
		if e != nil {
			return e
		}
		target := targets[m]
		if n.Spec.Unschedulable || !n.ready() || n.confirmed(target) || n.Metadata.Annotations[prefix+"request"] != encoded(n.proof(target)) {
			continue
		}
		if e = t.cordon(ctx, id, n, true); e != nil {
			return e
		}
		if _, e = t.kubectl(ctx, t.drainArgs(id)...); e != nil {
			return e
		}
		fresh, e := t.node(ctx, id)
		if e != nil || !fresh.ready() || !fresh.Spec.Unschedulable || fresh.Metadata.Labels[ownerKey] != n.Status.NodeInfo.BootID || fresh.proof(target) != n.proof(target) || !t.Updates.Window.Contains(time.Now(), false) || t.network(ctx) != nil {
			return blocked
		}
		latest, e := t.node(ctx, t.Name)
		if e != nil || latest.proof(installed) != cp.proof(installed) || !latest.confirmed(installed) || latest.Metadata.Annotations[prefix+"permit"] != "" {
			return blocked
		}
		return t.annotate(ctx, latest, "permit", encoded(permit{cp.proof(installed), target, n.Metadata.UID, n.Status.NodeInfo.BootID, time.Now().Add(50 * time.Minute)}))
	}
	return nil
}
