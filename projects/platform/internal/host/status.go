package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	api "github.com/sphr2k/platform/projects/platform/api/v1alpha1"
	"github.com/sphr2k/platform/projects/platform/internal/hostupdate"
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

// Status is one observed host.
type Status struct {
	Name         string            `json:"name"`
	Role         string            `json:"role"`
	Address      string            `json:"address"`
	Model        string            `json:"model"`
	Architecture string            `json:"architecture"`
	State        string            `json:"state"`
	Problem      string            `json:"problem,omitempty"`
	System       *System           `json:"system,omitempty"`
	Updates      *Updates          `json:"updates,omitempty"`
	Node         *NodeStatus       `json:"node,omitempty"`
	ImageGuard   *ImageGuardStatus `json:"imageGuard,omitempty"`
	Ingress      *Ingress          `json:"ingress,omitempty"`
	tone         resource.Tone
}

type System struct {
	Kairos          string   `json:"kairos"`
	Kernel          string   `json:"kernel"`
	Agent           string   `json:"agent"`
	Slot            string   `json:"slot"`
	UptimeSeconds   int64    `json:"uptimeSeconds"`
	Load            string   `json:"load"`
	MemoryBytes     uint64   `json:"memoryBytes"`
	MemoryAvailable uint64   `json:"memoryAvailableBytes"`
	DiskBytes       uint64   `json:"diskBytes"`
	DiskUsed        uint64   `json:"diskUsedBytes"`
	FailedUnits     []string `json:"failedUnits,omitempty"`
}

type Updates struct {
	Enabled       bool                `json:"enabled"`
	Timer         bool                `json:"timerActive"`
	Installed     *hostupdate.Release `json:"installed,omitempty"`
	Pending       *hostupdate.Release `json:"pending,omitempty"`
	Approved      *hostupdate.Release `json:"approved,omitempty"`
	ApprovedError string              `json:"approvedError,omitempty"`
	Window        string              `json:"window"`
	WantedWindow  string              `json:"wantedWindow"`
}

type NodeStatus struct {
	Ready     bool   `json:"ready"`
	Cordoned  bool   `json:"cordoned"`
	Kubelet   string `json:"kubelet"`
	Runtime   string `json:"runtime"`
	Joined    string `json:"joined"`
	Pods      int    `json:"pods"`
	Unhealthy int    `json:"unhealthyPods"`
}

type ImageGuardStatus struct {
	Mode             string         `json:"mode"`
	WantedMode       string         `json:"wantedMode"`
	Generation       int64          `json:"generation"`
	WantedGeneration int64          `json:"wantedGeneration"`
	Connected        bool           `json:"connected"`
	LastFailure      string         `json:"lastFailure,omitempty"`
	Problem          string         `json:"problem,omitempty"`
	Images           map[string]int `json:"imagesByCoverage"`
	Uncovered        []string       `json:"uncovered,omitempty"`
}

type Ingress struct {
	Forwarding bool   `json:"forwarding"`
	Network    bool   `json:"network"`
	Peer       string `json:"peer"`
}

// members is what the cluster knows about its hosts.
type members struct {
	nodes  map[string]core.Node
	pods   []core.Pod
	policy *api.ImageGuardPolicy
	err    error
}

func (s *Source) members(ctx context.Context, inventory Inventory, detail bool) members {
	config, err := s.REST(inventory)
	if err != nil {
		return members{err: err}
	}
	client, err := kubernetes.NewForConfig(config)
	if err != nil {
		return members{err: err}
	}
	list, err := client.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return members{err: err}
	}
	result := members{nodes: map[string]core.Node{}}
	for _, node := range list.Items {
		result.nodes[node.Name] = node
	}
	if !detail {
		return result
	}
	pods, err := client.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return members{err: err}
	}
	result.pods = pods.Items
	objects, err := dynamic.NewForConfig(config)
	if err != nil {
		return members{err: err}
	}
	// Without the policy the section says so. It does not hide the Nodes.
	raw, err := objects.Resource(api.GroupVersion.WithResource("imageguardpolicies")).Get(ctx, "default", metav1.GetOptions{})
	if err == nil {
		var policy api.ImageGuardPolicy
		if runtime.DefaultUnstructuredConverter.FromUnstructured(raw.Object, &policy) == nil {
			result.policy = &policy
		}
	}
	return result
}

// observe reads the machines and the cluster at the same time.
func (s *Source) observe(ctx context.Context, names []string, detail bool) ([]resource.Object, error) {
	inventory, err := s.Inventory()
	if err != nil {
		return nil, err
	}
	var known members
	statuses := make([]*Status, len(names))
	machines := make([]facts, len(names))
	failures := make([]error, len(names))
	var group sync.WaitGroup
	group.Go(func() { known = s.members(ctx, inventory, detail) })
	for i, name := range names {
		declared := inventory.host(name)
		statuses[i] = &Status{Name: name, Role: declared.Role, Address: declared.Address, Model: declared.Model, Architecture: declared.Architecture}
		group.Go(func() {
			run, end, err := s.Connect(ctx, inventory, name)
			if err != nil {
				failures[i] = fmt.Errorf("no SSH connection: %w", err)
				return
			}
			defer end()
			machines[i], failures[i] = readFacts(ctx, run)
		})
	}
	group.Wait()
	for i, status := range statuses {
		status.evaluate(inventory, machines[i], failures[i], known)
		if updates := status.Updates; detail && updates != nil {
			group.Go(func() {
				release, err := approved(ctx, inventory, inventory.host(status.Name).Image)
				if err != nil {
					updates.ApprovedError = err.Error()
					return
				}
				updates.Approved = &release
			})
		}
	}
	group.Wait()
	result := make([]resource.Object, len(statuses))
	for i, status := range statuses {
		result[i] = status
	}
	return result, nil
}

func (s *Status) evaluate(inventory Inventory, facts facts, failure error, known members) {
	if facts != nil {
		s.system(facts)
		s.updates(inventory, facts)
		if reason := facts.mismatch(inventory.host(s.Name)); reason != "" {
			failure = errors.New(reason)
		}
	}
	set := func(state string, tone resource.Tone) { s.State, s.tone = state, tone }
	if s.Role == EdgeRole {
		if facts != nil {
			s.Ingress = &Ingress{Forwarding: facts.has("active", "edge-ingress.service"), Network: facts.has("active", "systemd-networkd.service"), Peer: inventory.Gateway.Worker}
		}
		switch {
		case failure != nil:
			set("Unknown", resource.Attention)
		case s.Ingress.Forwarding && s.Ingress.Network:
			set("Ready", resource.Good)
		default:
			set("NotReady", resource.Bad)
		}
	} else {
		node, joined := known.nodes[s.Name]
		if joined {
			s.node(node, known)
		}
		switch {
		case known.err != nil:
			set("Unknown", resource.Attention)
			failure = errors.Join(fmt.Errorf("no Kubernetes state: %w", known.err), failure)
		case !joined:
			set("NotJoined", resource.Attention)
		case !s.Node.Ready:
			set("NotReady", resource.Bad)
		case s.Node.Cordoned:
			set("Cordoned", resource.Attention)
		default:
			set("Ready", resource.Good)
		}
	}
	if failure != nil {
		s.Problem = strings.ReplaceAll(failure.Error(), "\n", ", ")
	}
}

func (s *Status) system(facts facts) {
	total, available := facts.memory()
	size, used := facts.disk()
	s.System = &System{
		Kairos: facts.release("KAIROS_INIT_VERSION"), Kernel: facts["kernel"], UptimeSeconds: int64(facts.uptime() / time.Second),
		MemoryBytes: total, MemoryAvailable: available, DiskBytes: size, DiskUsed: used, FailedUnits: strings.Fields(facts["failed"]),
	}
	if load := strings.Fields(facts["/proc/loadavg"]); len(load) > 2 {
		s.System.Load = strings.Join(load[:3], " ")
	}
	for _, mode := range strings.Fields(facts["mode"]) {
		if slot, ok := strings.CutSuffix(mode, "_mode"); ok {
			s.System.Slot = slot
		}
	}
	var build struct{ Version string }
	if json.Unmarshal([]byte(facts["agent"]), &build) == nil {
		s.System.Agent = build.Version
	}
}

func (s *Status) updates(inventory Inventory, facts facts) {
	window := inventory.Platform.Updates.Window
	u := &Updates{}
	if s.Role == EdgeRole {
		var live struct {
			Enabled          bool
			Timezone, Window string
		}
		if json.Unmarshal([]byte(facts[edgeUpdate]), &live) == nil {
			u.Enabled, u.Window = live.Enabled, live.Window+" "+live.Timezone
		}
		u.WantedWindow = inventory.Edge.Window.Start + " " + inventory.Edge.Window.Timezone
		u.Timer = facts.has("active", "platform-edge-update.timer")
	} else {
		start := func(controlPlane, worker string) string {
			if s.Role == ControlPlane {
				return controlPlane
			}
			return worker
		}
		var live hostupdate.Topology
		if json.Unmarshal([]byte(facts[topologyPath]), &live) == nil {
			u.Enabled = live.Updates.Enabled
			u.Window = start(live.Updates.Window.ControlPlane, live.Updates.Window.Worker) + " " + live.Updates.Window.Timezone
		}
		u.WantedWindow = start(window.ControlPlane, window.Worker) + " " + window.Timezone
		u.Timer = facts.has("active", "platform-server-update.timer")
	}
	if journal := facts.journal(s.Role); journal != nil {
		u.Installed = &journal.Installed
		if journal.Pending != nil {
			u.Pending = &journal.Pending.Target
		}
	}
	s.Updates = u
}

func (s *Status) node(node core.Node, known members) {
	n := &NodeStatus{Cordoned: node.Spec.Unschedulable, Kubelet: node.Status.NodeInfo.KubeletVersion, Runtime: node.Status.NodeInfo.ContainerRuntimeVersion, Joined: node.CreationTimestamp.UTC().Format(time.RFC3339)}
	for _, condition := range node.Status.Conditions {
		if condition.Type == core.NodeReady {
			n.Ready = condition.Status == core.ConditionTrue
		}
	}
	s.Node = n
	var policy imageguard.Policy
	compiled := false
	if known.policy != nil {
		compiledPolicy, err := imageguard.Compile(known.policy.Spec.Policy())
		policy, compiled = compiledPolicy, err == nil
		observed := known.policy.Status.Nodes[s.Name]
		s.ImageGuard = &ImageGuardStatus{
			Mode: observed.Mode, WantedMode: known.policy.Spec.Mode, Generation: observed.ObservedGeneration, WantedGeneration: known.policy.Generation,
			Connected: observed.Connected, LastFailure: observed.LastFailure, Problem: observed.Problem, Images: map[string]int{},
		}
	}
	seen := map[string]bool{}
	for _, pod := range known.pods {
		if pod.Spec.NodeName != s.Name || pod.Status.Phase == core.PodSucceeded {
			continue
		}
		n.Pods++
		if !healthy(pod) {
			n.Unhealthy++
		}
		if !compiled {
			continue
		}
		for _, id := range ImageIDs(pod) {
			if seen[id] {
				continue
			}
			seen[id] = true
			coverage := policy.Coverage(id)
			s.ImageGuard.Images[coverage]++
			if coverage == "uncovered" || coverage == "unresolved" {
				s.ImageGuard.Uncovered = append(s.ImageGuard.Uncovered, id)
			}
		}
	}
}

// ImageIDs lists the resolved images of a pod.
func ImageIDs(pod core.Pod) []string {
	var result []string
	for _, statuses := range [][]core.ContainerStatus{pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses, pod.Status.EphemeralContainerStatuses} {
		for _, status := range statuses {
			if id := strings.TrimPrefix(status.ImageID, "docker-pullable://"); id != "" {
				result = append(result, id)
			}
		}
	}
	return result
}

func healthy(pod core.Pod) bool {
	for _, condition := range pod.Status.Conditions {
		if condition.Type == core.PodReady {
			return condition.Status == core.ConditionTrue
		}
	}
	return false
}
