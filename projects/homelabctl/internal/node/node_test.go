package node

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

type memProvider struct {
	state        backend.State
	inspectErr   error
	createErr    error
	deleteErr    error
	verifyErr    error
	created      []string
	deleted      int
	updated      int
	bootstrapped int
	userData     string
}

func (m *memProvider) Inspect(context.Context, config.Node) (backend.State, error) {
	return m.state, m.inspectErr
}
func (m *memProvider) Create(_ context.Context, node config.Node, userData string) (backend.CreateResult, error) {
	if m.createErr != nil {
		return backend.CreateResult{}, m.createErr
	}
	m.created = append(m.created, node.Name)
	m.userData = userData
	m.state = backend.State{Exists: true, ID: "42", IPv4: "203.0.113.10", Status: "running"}
	return backend.CreateResult{ProviderID: "42", PublicIPv4: "203.0.113.10"}, nil
}
func (m *memProvider) BootstrapExisting(_ context.Context, node config.Node, userData string) (backend.CreateResult, error) {
	m.bootstrapped++
	m.userData = userData
	return backend.CreateResult{ProviderID: m.state.ID, PublicIPv4: m.state.IPv4}, nil
}
func (m *memProvider) Update(_ context.Context, node config.Node) error {
	m.updated++
	if node.Placement.BidPrice != "" {
		m.state.BidPrice = node.Placement.BidPrice
	}
	return nil
}
func (m *memProvider) Delete(context.Context, config.Node) error {
	m.deleted++
	m.state.Exists = false
	return m.deleteErr
}
func (m *memProvider) Verify(context.Context, config.Node) error { return m.verifyErr }

type memEnroll struct {
	prepares int
	err      error
}

func (m *memEnroll) Check(context.Context, config.Node, string) ([]string, error) { return nil, nil }
func (m *memEnroll) Apply(context.Context, config.Node, string) error             { m.prepares++; return m.err }

type memRender struct {
	out string
	err error
}

func (m memRender) Render(config.Node, []byte) (string, error) { return m.out, m.err }

type memSSH struct {
	reachErr error
	waitErr  error
}

func (m memSSH) Reachable(context.Context, string, string, time.Duration) error {
	return m.reachErr
}
func (m memSSH) WaitCloudInit(context.Context, string, string, time.Duration) error {
	return m.waitErr
}

type memKube struct {
	node                    *corev1.Node
	ready                   *corev1.Node
	readyAfterGets          int
	gets                    int
	getErr                  error
	deleted                 int
	cilium                  bool
	ciliumErr               error
	cordoned                int
	uncordoned              int
	evicted                 []string
	forceDeleted            []string
	pods                    []corev1.Pod
	labels                  map[string]string
	ciliumAnnotationAtCheck string
}

func (m *memKube) GetNode(context.Context, string) (*corev1.Node, error) {
	m.gets++
	if m.getErr != nil {
		return nil, m.getErr
	}
	if m.ready != nil && m.readyAfterGets > 0 && m.gets >= m.readyAfterGets {
		return m.ready, nil
	}
	if m.node == nil {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "nodes"}, "missing")
	}
	return m.node, nil
}
func (m *memKube) DeleteNode(context.Context, string) error {
	m.deleted++
	m.node = nil
	return nil
}
func (m *memKube) Cordon(context.Context, string) error   { m.cordoned++; return nil }
func (m *memKube) Uncordon(context.Context, string) error { m.uncordoned++; return nil }
func (m *memKube) ListNodePods(context.Context, string) ([]corev1.Pod, error) {
	return m.pods, nil
}
func (m *memKube) Evict(_ context.Context, ns, name string) error {
	m.evicted = append(m.evicted, ns+"/"+name)
	return nil
}
func (m *memKube) ForceDeletePod(_ context.Context, ns, name string) error {
	m.forceDeleted = append(m.forceDeleted, ns+"/"+name)
	return nil
}
func (m *memKube) CiliumReady(context.Context, string) (bool, error) {
	if m.node != nil {
		m.ciliumAnnotationAtCheck = m.node.Annotations[kube.CiliumIPv6PodCIDRAnnotation]
	}
	return m.cilium, m.ciliumErr
}
func (m *memKube) EnsureLabels(_ context.Context, _ string, labels map[string]string) error {
	m.labels = labels
	return nil
}
func (m *memKube) EnsureNodeAnnotations(_ context.Context, _ string, annotations map[string]string) error {
	if m.node == nil {
		return nil
	}
	if m.node.Annotations == nil {
		m.node.Annotations = map[string]string{}
	}
	for key, value := range annotations {
		m.node.Annotations[key] = value
	}
	return nil
}

type recordingProgress struct{ events []string }

func (p *recordingProgress) Start(phase Phase) { p.events = append(p.events, "start "+string(phase)) }
func (p *recordingProgress) Succeed(phase Phase, _ ...Detail) {
	p.events = append(p.events, "succeed "+string(phase))
}
func (p *recordingProgress) Fail(phase Phase, _ error) {
	p.events = append(p.events, "fail "+string(phase))
}
func (p *recordingProgress) Skip(phase Phase, _ ...Detail) {
	p.events = append(p.events, "skip "+string(phase))
}

func cattle() config.Node {
	return config.Node{
		Name:      "homelab-node-2",
		Provider:  config.ProviderHCloud,
		Lifecycle: config.LifecycleCattle,
		Auth:      config.Auth{Username: "ubuntu", SSHPublicKey: "ssh-ed25519 AAAA test"},
		Placement: config.Placement{Location: "fsn1", ServerType: "cx33", Firewall: "fw"},
		Image:     config.Image{Name: "ubuntu-24.04"},
		Labels:    map[string]string{"homelab.sphr2k.io/location": "cloud"},
	}
}

func ociNodeForNodeTests() config.Node {
	return config.Node{
		Name: "homelab-node-3", Provider: config.ProviderOCI, Lifecycle: config.LifecycleCattle,
		ProviderCredentials: config.ProviderCredentials{DopplerSecret: "OCI_CREDENTIALS"},
		Auth:                config.Auth{Username: "ubuntu", SSHPublicKey: "ssh-ed25519 AAAA test"},
		Resources:           config.Resources{CPU: 2, MemoryMiB: 12288}, Storage: config.Storage{DiskGiB: 200},
		Placement: config.Placement{Location: "eu-frankfurt-1", ServerType: "VM.Standard.A1.Flex", AvailabilityDomain: "1", VCNCIDR: "10.72.0.0/16", SubnetCIDR: "10.72.0.0/24"},
		Image:     config.Image{Name: "ubuntu-24.04-arm64"},
		Labels:    map[string]string{"homelab.sphr2k.io/location": "cloud", "homelab.sphr2k.io/provider": "oci", "node.kubernetes.io/instance-type": "VM.Standard.A1.Flex"},
	}
}

func readyNodeObj(name, ip string, labels map[string]string) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: ip}},
		},
	}
}

func newCreator(p *memProvider, e *memEnroll, k *memKube, ssh memSSH) *Creator {
	return &Creator{
		Provider:   p,
		HostConfig: e,
		Renderer:   memRender{out: "#cloud-config\nhostname: n\n"},
		SSH:        ssh,
		Kube:       k,
		Timeout:    time.Second,
		Poll:       time.Millisecond,
		SSHWait:    time.Millisecond,
	}
}

func TestCreateAcceptsProviderSelectedNodeAddress(t *testing.T) {
	p := &memProvider{}
	e := &memEnroll{}
	k := &memKube{
		ready:          readyNodeObj("homelab-node-2", "198.51.100.27", map[string]string{"homelab.sphr2k.io/location": "cloud"}),
		readyAfterGets: 2,
		cilium:         true,
	}
	c := newCreator(p, e, k, memSSH{})
	got, err := c.Create(context.Background(), cattle())
	if err != nil {
		t.Fatal(err)
	}
	if got.ProviderID != "42" || !got.CiliumReady || p.userData == "" {
		t.Fatalf("result = %#v userdata=%q", got, p.userData)
	}

}

func TestCreateSetsCiliumIPv6PodCIDRBeforeDataplaneCheck(t *testing.T) {
	node := cattle()
	node.CiliumIPv6PodCIDR = "fd42:244:2::/96"
	k := &memKube{
		node:   readyNodeObj(node.Name, "198.51.100.27", node.Labels),
		cilium: true,
	}
	p := &memProvider{state: backend.State{Exists: true, ID: "42", IPv4: "198.51.100.27"}}
	creator := newCreator(p, &memEnroll{}, k, memSSH{})

	if _, err := creator.BootstrapExisting(context.Background(), node); err != nil {
		t.Fatalf("BootstrapExisting() error = %v", err)
	}
	if k.ciliumAnnotationAtCheck != node.CiliumIPv6PodCIDR {
		t.Fatalf("Cilium annotation at readiness check = %q, want %q", k.ciliumAnnotationAtCheck, node.CiliumIPv6PodCIDR)
	}
}

func TestCreateRejectsExistingProviderBeforeEnrollment(t *testing.T) {
	p := &memProvider{state: backend.State{Exists: true, ID: "1"}}
	e := &memEnroll{}
	c := newCreator(p, e, &memKube{}, memSSH{})
	_, err := c.Create(context.Background(), cattle())
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("err = %v", err)
	}
	if e.prepares != 0 {
		t.Fatal("enrollment must not run")
	}
}

func TestCreateRemovesMatchingStaleNode(t *testing.T) {
	p := &memProvider{}
	e := &memEnroll{}
	k := &memKube{
		node: &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "homelab-node-2", Labels: map[string]string{"homelab.sphr2k.io/location": "cloud"}},
			Spec:       corev1.NodeSpec{ProviderID: "hcloud://42"},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}},
				Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "192.168.200.2"}},
			},
		},
		ready:          readyNodeObj("homelab-node-2", "192.168.200.2", map[string]string{"homelab.sphr2k.io/location": "cloud"}),
		readyAfterGets: 3,
		cilium:         true,
	}
	if _, err := newCreator(p, e, k, memSSH{}).Create(context.Background(), cattle()); err != nil {
		t.Fatal(err)
	}
	if k.deleted != 1 {
		t.Fatalf("stale node deleted = %d", k.deleted)
	}
}

func TestCreateRefusesReadyNode(t *testing.T) {
	p := &memProvider{}
	e := &memEnroll{}
	k := &memKube{node: readyNodeObj("homelab-node-2", "192.168.200.2", nil)}
	_, err := newCreator(p, e, k, memSSH{}).Create(context.Background(), cattle())
	if err == nil || !strings.Contains(err.Error(), "Ready") {
		t.Fatalf("err = %v", err)
	}
	if e.prepares != 0 || len(p.created) != 0 {
		t.Fatal("must not enroll or create")
	}
}

func TestCreateReportsLabelMismatch(t *testing.T) {
	p := &memProvider{}
	e := &memEnroll{}
	k := &memKube{
		ready:          readyNodeObj("homelab-node-2", "192.168.200.2", map[string]string{"other": "x"}),
		readyAfterGets: 2,
		cilium:         true,
	}
	_, err := newCreator(p, e, k, memSSH{}).Create(context.Background(), cattle())
	if err == nil || !strings.Contains(err.Error(), "homelab.sphr2k.io/location") {
		t.Fatalf("err = %v", err)
	}
}

func TestCreateRejectsPet(t *testing.T) {
	node := cattle()
	node.Lifecycle = config.LifecyclePet
	_, err := newCreator(&memProvider{}, &memEnroll{}, &memKube{}, memSSH{}).Create(context.Background(), node)
	if err == nil || !strings.Contains(err.Error(), "pet") {
		t.Fatalf("err = %v", err)
	}
}

func TestCreateAppliesHostConfigAfterCloudInitBeforeReadiness(t *testing.T) {
	p := &memProvider{}
	k := &memKube{ready: readyNodeObj("homelab-node-2", "192.0.2.2", cattle().Labels), readyAfterGets: 2, cilium: true}
	c := newCreator(p, &memEnroll{}, k, memSSH{})
	h := &memHostConfig{}
	c.HostConfig = h
	progress := &recordingProgress{}
	c.Progress = progress
	if _, err := c.Create(context.Background(), cattle()); err != nil {
		t.Fatal(err)
	}
	if h.applies != 1 {
		t.Fatalf("host applies=%d", h.applies)
	}
	events := strings.Join(progress.events, ",")
	if !strings.Contains(events, "succeed wait-replacement,start host-config,succeed host-config,start wait-kubernetes") {
		t.Fatal(events)
	}
}
func TestCreateHostConfigFailureBlocksReadiness(t *testing.T) {
	p := &memProvider{}
	k := &memKube{}
	c := newCreator(p, &memEnroll{}, k, memSSH{})
	c.HostConfig = &memHostConfig{err: fmt.Errorf("host failed")}
	if _, err := c.Create(context.Background(), cattle()); err == nil || !strings.Contains(err.Error(), "host failed") {
		t.Fatal(err)
	}
	if k.gets != 1 {
		t.Fatalf("nodeGets=%d", k.gets)
	}
}
