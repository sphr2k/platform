package node

import (
	"context"
	"fmt"

	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func newApplier(p *memProvider, e *memEnroll, k *memKube) *Applier {
	return &Applier{Replacer: *newReplacer(p, e, k)}
}

func TestApplyCreatesWhenAbsent(t *testing.T) {
	p := &memProvider{}
	e := &memEnroll{}
	k := &memKube{cilium: true, ready: readyNodeObj("homelab-node-2", "192.168.200.2", map[string]string{"homelab.sphr2k.io/location": "cloud"}), readyAfterGets: 3}
	got, err := newApplier(p, e, k).Apply(context.Background(), cattle(), true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Action != "create" || p.deleted != 0 {
		t.Fatalf("got %#v deleted=%d", got, p.deleted)
	}
}

func TestApplyNoopsWhenDeclaredMatches(t *testing.T) {
	node := cattle()
	p := &memProvider{state: backend.State{Exists: true, ID: "1", IPv4: "203.0.113.9", Type: "cx33", Location: "fsn1", Image: "ubuntu-24.04", Status: "running"}}
	k := &memKube{node: readyNodeObj(node.Name, "192.168.200.2", node.Labels)}
	got, err := newApplier(p, &memEnroll{}, k).Apply(context.Background(), node, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Action != "noop" || p.updated != 0 || p.deleted != 0 {
		t.Fatalf("got %#v updated=%d deleted=%d", got, p.updated, p.deleted)
	}
}

func TestPlanIncludesCiliumIPv6PodCIDRDrift(t *testing.T) {
	node := cattle()
	node.CiliumIPv6PodCIDR = "fd42:244:2::/96"
	p := &memProvider{state: backend.State{Exists: true, ID: "1", IPv4: "203.0.113.9", Type: "cx33", Location: "fsn1", Image: "ubuntu-24.04", Status: "running"}}
	k := &memKube{node: readyNodeObj(node.Name, "192.168.200.2", node.Labels)}
	plan, err := newApplier(p, &memEnroll{}, k).Plan(context.Background(), node)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Action != "update" || strings.Join(plan.Fields, ",") != "ciliumIPv6PodCIDR" {
		t.Fatalf("Plan() = %#v, want annotation-only update", plan)
	}
}

func TestApplyUpdatesCiliumIPv6PodCIDRAnnotationInPlace(t *testing.T) {
	node := cattle()
	node.CiliumIPv6PodCIDR = "fd42:244:2::/96"
	p := &memProvider{state: backend.State{Exists: true, ID: "1", IPv4: "203.0.113.9", Type: "cx33", Location: "fsn1", Image: "ubuntu-24.04", Status: "running"}}
	k := &memKube{node: readyNodeObj(node.Name, "192.168.200.2", node.Labels)}
	result, err := newApplier(p, &memEnroll{}, k).Apply(context.Background(), node, true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Action != "update" || k.node.Annotations["network.cilium.io/ipv6-pod-cidr"] != node.CiliumIPv6PodCIDR || p.updated != 0 {
		t.Fatalf("result=%#v annotations=%#v providerUpdates=%d", result, k.node.Annotations, p.updated)
	}
}

type plannedMemProvider struct {
	*memProvider
	plan backend.PlanResult
}

func (p *plannedMemProvider) Plan(context.Context, config.Node) (backend.PlanResult, error) {
	return p.plan, nil
}

func TestPlanTreatsEmptyInfrastructurePlanAsNoProviderPlan(t *testing.T) {
	node := cattle()
	base := &memProvider{state: backend.State{Exists: true, ID: "1", IPv4: "203.0.113.9", Type: "cx33", Location: "fsn1", Image: "ubuntu-24.04", Status: "running"}}
	provider := &plannedMemProvider{memProvider: base}
	creator := newCreator(base, &memEnroll{}, &memKube{}, memSSH{})
	creator.Provider = provider
	creator.Kube = &memKube{node: readyNodeObj(node.Name, "192.168.200.2", node.Labels)}
	a := &Applier{Replacer: Replacer{Creator: *creator}}

	got, err := a.Plan(context.Background(), node)
	if err != nil {
		t.Fatalf("Plan() error = %v", err)
	}
	if got.Action != "noop" {
		t.Fatalf("Plan() = %#v, want noop for backend without infrastructure planning", got)
	}
}

func TestPlanSurfacesOpenTofuInstanceReplacement(t *testing.T) {
	base := &memProvider{state: backend.State{Exists: true, ID: "ocid1.instance.old", IPv4: "203.0.113.9", Type: "VM.Standard.A1.Flex", Location: "eu-frankfurt-1", Image: "ubuntu-24.04-arm64", Status: "running"}}
	provider := &plannedMemProvider{memProvider: base, plan: backend.PlanResult{Action: "replace", Fields: []string{"oci_core_instance.worker"}}}
	creator := newCreator(base, &memEnroll{}, &memKube{}, memSSH{})
	creator.Provider = provider
	a := &Applier{Replacer: Replacer{Creator: *creator}}
	node := ociNodeForNodeTests()
	kube := &memKube{node: readyNodeObj(node.Name, "192.0.2.10", node.Labels)}
	a.Kube = kube
	got, err := a.Plan(context.Background(), node)
	if err != nil {
		t.Fatal(err)
	}
	if got.Action != "replace" || len(got.Fields) != 1 || got.Fields[0] != "oci_core_instance.worker" {
		t.Fatalf("Plan() = %#v", got)
	}
}

func TestApplyUpdatesLabelsInPlace(t *testing.T) {
	node := cattle()
	node.Labels["homelab.sphr2k.io/ingress"] = "true"
	p := &memProvider{state: backend.State{Exists: true, ID: "1", IPv4: "203.0.113.9", Type: "cx33", Location: "fsn1", Image: "ubuntu-24.04", Status: "running"}}
	k := &memKube{node: readyNodeObj(node.Name, "192.168.200.2", map[string]string{"homelab.sphr2k.io/location": "cloud"})}
	got, err := newApplier(p, &memEnroll{}, k).Apply(context.Background(), node, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Action != "update" || strings.Join(got.Fields, ",") != "labels" || p.deleted != 0 {
		t.Fatalf("got %#v deleted=%d", got, p.deleted)
	}
	if k.labels["homelab.sphr2k.io/ingress"] != "true" {
		t.Fatalf("labels = %#v", k.labels)
	}
}

func TestApplyUpdatesSpotBidInPlace(t *testing.T) {
	node := cattle()
	node.Provider = config.ProviderSpot
	node.Placement.BidPrice = "0.01"
	p := &memProvider{state: backend.State{Exists: true, ID: "1", IPv4: "203.0.113.9", Type: "cx33", Location: "fsn1", Image: "ubuntu-24.04", BidPrice: "0.04", Status: "running"}}
	k := &memKube{node: readyNodeObj(node.Name, "192.168.200.2", node.Labels)}
	got, err := newApplier(p, &memEnroll{}, k).Apply(context.Background(), node, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Action != "update" || strings.Join(got.Fields, ",") != "bid" || p.updated != 1 || p.deleted != 0 {
		t.Fatalf("got %#v updated=%d deleted=%d", got, p.updated, p.deleted)
	}
}

func TestApplyReconcilesFirewallDriftInPlace(t *testing.T) {
	node := cattle()
	p := &memProvider{state: backend.State{Exists: true, ID: "1", IPv4: "203.0.113.9", Type: "cx33", Location: "fsn1", Image: "ubuntu-24.04", Status: "running", FirewallDrift: true}}
	k := &memKube{node: readyNodeObj(node.Name, "192.168.200.2", node.Labels)}

	got, err := newApplier(p, &memEnroll{}, k).Apply(context.Background(), node, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Action != "update" || strings.Join(got.Fields, ",") != "firewall" || p.updated != 1 || p.deleted != 0 {
		t.Fatalf("got %#v updated=%d deleted=%d", got, p.updated, p.deleted)
	}
}

func TestApplyReplacesWhenKubernetesNodeMissing(t *testing.T) {
	node := cattle()
	p := &memProvider{state: backend.State{Exists: true, ID: "1", IPv4: "203.0.113.9", Type: "cx33", Location: "fsn1", Image: "ubuntu-24.04", Status: "running"}}
	k := &memKube{
		ready:          readyNodeObj(node.Name, "192.168.200.2", node.Labels),
		readyAfterGets: 4,
		cilium:         true,
	}
	got, err := newApplier(p, &memEnroll{}, k).Apply(context.Background(), node, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Action != "replace" || strings.Join(got.Fields, ",") != "kubernetes" || p.deleted != 1 {
		t.Fatalf("got %#v deleted=%d", got, p.deleted)
	}
}

func TestApplyReplacesWhenKubernetesNodeIsNotReady(t *testing.T) {
	node := cattle()
	p := &memProvider{state: backend.State{Exists: true, ID: "1", IPv4: "203.0.113.9", Type: "cx33", Location: "fsn1", Image: "ubuntu-24.04", Status: "running"}}
	k := &memKube{
		node: &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: node.Name, Labels: node.Labels},
			Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}}},
		},
		ready:          readyNodeObj(node.Name, "192.168.200.2", node.Labels),
		readyAfterGets: 4,
		cilium:         true,
	}

	got, err := newApplier(p, &memEnroll{}, k).Apply(context.Background(), node, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Action != "replace" || strings.Join(got.Fields, ",") != "kubernetes" || p.deleted != 1 {
		t.Fatalf("got %#v deleted=%d", got, p.deleted)
	}
}

func TestApplyRecoversAssignedSpotServerWhenKubernetesNodeIsNotReady(t *testing.T) {
	node := cattle()
	node.Provider = config.ProviderSpot
	node.Placement = config.Placement{Location: "uk-lon-1", ServerType: "mh.vs1.medium-lon", Org: "janw", Cloudspace: "homelab", Pool: "pool", BidPrice: "0.01"}
	node.Image.Name = "ubuntu24.04"
	p := &memProvider{state: backend.State{Exists: true, ID: "spot-1", IPv4: "203.0.113.9", Type: node.Placement.ServerType, Location: node.Placement.Location, Image: node.Image.Name, BidPrice: node.Placement.BidPrice, Status: "running"}}
	k := &memKube{
		node: &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: node.Name, Labels: node.Labels},
			Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionUnknown}}},
		},
		pods:           []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Namespace: "argocd", Name: "controller"}}},
		ready:          readyNodeObj(node.Name, "192.168.200.2", node.Labels),
		readyAfterGets: 3,
		cilium:         true,
	}

	got, err := newApplier(p, &memEnroll{}, k).Apply(context.Background(), node, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Action != "recover" || p.bootstrapped != 1 || p.deleted != 0 {
		t.Fatalf("got %#v bootstrapped=%d deleted=%d", got, p.bootstrapped, p.deleted)
	}
	if strings.Join(k.forceDeleted, ",") != "argocd/controller" || k.deleted != 1 {
		t.Fatalf("force deleted=%v node deleted=%d", k.forceDeleted, k.deleted)
	}
}

func TestApplyReplacesOnServerTypeDrift(t *testing.T) {
	node := cattle()
	node.Placement.ServerType = "cx23"
	p := &memProvider{state: backend.State{Exists: true, ID: "1", IPv4: "203.0.113.9", Type: "cx33", Location: "fsn1", Image: "ubuntu-24.04", Status: "running"}}
	k := &memKube{
		node:           readyNodeObj(node.Name, "192.168.200.2", node.Labels),
		ready:          readyNodeObj(node.Name, "192.168.200.2", node.Labels),
		readyAfterGets: 4,
		cilium:         true,
	}
	got, err := newApplier(p, &memEnroll{}, k).Apply(context.Background(), node, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Action != "replace" || strings.Join(got.Fields, ",") != "type" || p.deleted != 1 {
		t.Fatalf("got %#v deleted=%d", got, p.deleted)
	}
}

type memHostConfig struct {
	changes         []string
	err             error
	checks, applies int
	afterCheck      func()
}

func (h *memHostConfig) Check(context.Context, config.Node, string) ([]string, error) {
	h.checks++
	if h.afterCheck != nil {
		h.afterCheck()
	}
	return h.changes, h.err
}
func (h *memHostConfig) Apply(context.Context, config.Node, string) error {
	h.applies++
	h.changes = nil
	return h.err
}

func TestApplyConvergesHostConfigurationWithoutProviderMutation(t *testing.T) {
	n := cattle()
	p := &memProvider{state: backend.State{Exists: true, IPv4: "192.0.2.1"}}
	k := &memKube{node: readyNodeObj(n.Name, "192.0.2.2", n.Labels)}
	a := newApplier(p, &memEnroll{}, k)
	host := &memHostConfig{changes: []string{"oci: remove image reject"}}
	a.HostConfig = host
	plan, err := a.Plan(context.Background(), n)
	if err != nil || plan.Action != "update" || strings.Join(plan.Fields, ",") != "hostConfig" || len(plan.Details) != 1 {
		t.Fatalf("plan=%#v err=%v", plan, err)
	}
	if host.applies != 0 {
		t.Fatal("plan mutated host")
	}
	result, err := a.ApplyPlanned(context.Background(), n, *plan, true)
	if err != nil || result.Action != "update" || host.applies != 1 || p.updated != 0 || p.deleted != 0 {
		t.Fatalf("result=%#v err=%v host=%#v provider=%#v", result, err, host, p)
	}
	plan, err = a.Plan(context.Background(), n)
	if err != nil || plan.Action != "noop" {
		t.Fatalf("second plan=%#v err=%v", plan, err)
	}
}
func TestHostConfigurationCheckFailureDoesNotBecomeNoop(t *testing.T) {
	n := cattle()
	p := &memProvider{state: backend.State{Exists: true, IPv4: "192.0.2.1"}}
	a := newApplier(p, &memEnroll{}, &memKube{node: readyNodeObj(n.Name, "192.0.2.2", n.Labels)})
	a.HostConfig = &memHostConfig{err: fmt.Errorf("SSH denied")}
	if _, err := a.Plan(context.Background(), n); err == nil {
		t.Fatal("check failure ignored")
	}
}
func TestApplyRejectsChangedHostChangesBeforeMutation(t *testing.T) {
	n := cattle()
	p := &memProvider{state: backend.State{Exists: true, IPv4: "192.0.2.1"}}
	a := newApplier(p, &memEnroll{}, &memKube{node: readyNodeObj(n.Name, "192.0.2.2", n.Labels)})
	h := &memHostConfig{changes: []string{"first"}}
	a.HostConfig = h
	plan, err := a.Plan(context.Background(), n)
	if err != nil {
		t.Fatal(err)
	}
	h.changes = []string{"different"}
	if _, err := a.ApplyPlanned(context.Background(), n, *plan, true); err == nil || h.applies != 0 {
		t.Fatalf("err=%v applies=%d", err, h.applies)
	}
}

func TestHostDetailsDoNotHideOtherNodeDrift(t *testing.T) {
	n := cattle()
	p := &memProvider{state: backend.State{Exists: true, IPv4: "192.0.2.1"}}
	a := newApplier(p, &memEnroll{}, &memKube{node: readyNodeObj(n.Name, "192.0.2.2", nil)})
	a.HostConfig = &memHostConfig{changes: []string{"base: disable loader"}}
	plan, err := a.Plan(context.Background(), n)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(plan.Details, ","), "labels") {
		t.Fatalf("other drift hidden: %#v", plan)
	}
}

func TestPetExistingHostUpgradeDoesNotProvisionOrDrain(t *testing.T) {
	n := cattle()
	n.Lifecycle = config.LifecyclePet
	n.Network.IPv4.Address = "10.0.7.20"
	host := &memHostConfig{changes: []string{"kubelet: 1.36.0 -> 1.37.0"}}
	cluster := &memKube{}
	a := &Applier{HostOnly: true, Worker: host, HostConfig: host, Kube: cluster}
	result, err := a.Apply(context.Background(), n, true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Action != "update" || host.applies != 1 || cluster.cordoned != 0 || cluster.deleted != 0 || len(cluster.forceDeleted) != 0 {
		t.Fatalf("result=%+v cluster=%+v host=%+v", result, cluster, host)
	}
}
