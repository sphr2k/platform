package status

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/ssh"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

type fakeProvider struct {
	state backend.State
	err   error
}

func (f fakeProvider) Inspect(context.Context, config.Node) (backend.State, error) {
	return f.state, f.err
}

type fakeKube struct {
	node      *corev1.Node
	err       error
	pods      []corev1.Pod
	podsErr   error
	cilium    bool
	ciliumErr error
}

func (f fakeKube) GetNode(context.Context, string) (*corev1.Node, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.node == nil {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "nodes"}, "missing")
	}
	return f.node, nil
}
func (f fakeKube) ListNodePods(context.Context, string) ([]corev1.Pod, error) {
	return f.pods, f.podsErr
}
func (f fakeKube) CiliumReady(context.Context, string) (bool, error) { return f.cilium, f.ciliumErr }

type fakeSSH struct {
	err      error
	state    string
	facts    ssh.HostFacts
	factsErr error
}

func (f fakeSSH) Reachable(context.Context, string, string, time.Duration) error { return f.err }
func (f fakeSSH) CloudInitState(context.Context, string, string, time.Duration) (string, error) {
	return f.state, f.err
}
func (f fakeSSH) HostFacts(context.Context, string, string, time.Duration) (ssh.HostFacts, error) {
	return f.facts, f.factsErr
}

func testNode() config.Node {
	return config.Node{
		Name:      "n2",
		Provider:  config.ProviderHCloud,
		Lifecycle: config.LifecycleCattle,
		Auth:      config.Auth{Username: "ubuntu"},
		Labels:    map[string]string{"role": "worker"},
		Placement: config.Placement{Location: "fsn1", ServerType: "cx33"},
		Image:     config.Image{Name: "ubuntu-24.04"},
	}
}

func readyNode() *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "n2",
			CreationTimestamp: metav1.NewTime(time.Now().Add(-48 * time.Hour)),
			Labels:            map[string]string{"role": "worker", "homelab.sphr2k.io/location": "cloud"},
			Annotations:       map[string]string{"io.cilium.network.ipv4-pod-cidr": "10.244.2.0/24"},
		},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "192.168.200.2"}},
			Capacity: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("4"),
				corev1.ResourceMemory: resource.MustParse("8Gi"),
			},
			NodeInfo: corev1.NodeSystemInfo{
				KubeletVersion:          "v1.34.3",
				OSImage:                 "Ubuntu 24.04.2 LTS",
				KernelVersion:           "6.8.0-71-generic",
				Architecture:            "amd64",
				ContainerRuntimeVersion: "containerd://2.1.3",
			},
		},
	}
}

func successSSH() fakeSSH {
	return fakeSSH{
		state: "status: done",
		facts: ssh.HostFacts{UptimeSeconds: 172800, Load: "0.10 0.08 0.05", Kernel: "6.8.0-71-generic", DiskUsedPercent: 42, DiskAvail: "12G"},
	}
}

func successProvider() fakeProvider {
	return fakeProvider{state: backend.State{
		Exists: true, ID: "1", Status: "running", IPv4: "203.0.113.10",
		Type: "cx33", Location: "fsn1", Image: "ubuntu-24.04",
		Created: time.Now().Add(-30 * 24 * time.Hour).UTC().Format(time.RFC3339),
	}}
}

func TestCheckAllSuccess(t *testing.T) {
	c := &Checker{
		Provider:        successProvider(),
		Kube:            fakeKube{node: readyNode(), cilium: true},
		SSH:             successSSH(),
		ExpectedKubelet: "1.34.3",
	}
	report := c.Check(context.Background(), testNode())
	if report.HasRequiredFailures() {
		t.Fatalf("%+v", report)
	}
	if report.SchemaVersion != "2" {
		t.Fatalf("schema version = %q, want 2", report.SchemaVersion)
	}
}

func TestCiliumReadinessIsSoleDataplaneHealthCheck(t *testing.T) {
	c := &Checker{
		Provider:        successProvider(),
		Kube:            fakeKube{node: readyNode(), cilium: true},
		SSH:             successSSH(),
		ExpectedKubelet: "1.34.3",
	}

	report := c.Check(context.Background(), testNode())
	if report.HasRequiredFailures() {
		t.Fatalf("ready Cilium must be sufficient for dataplane health: %+v", report)
	}
}

func TestProviderErrorPreservesIndependence(t *testing.T) {
	c := &Checker{
		Provider: fakeProvider{err: fmt.Errorf("hcloud down")},
		Kube:     fakeKube{node: readyNode(), cilium: true},
		SSH:      successSSH(),
	}
	report := c.Check(context.Background(), testNode())
	if report.Provider.State != StateUnavailable {
		t.Fatalf("provider = %+v", report.Provider)
	}
	if report.SSH.State != StateSkipped {
		t.Fatalf("ssh = %+v", report.SSH)
	}
	if report.Kubernetes.State != StateOK {
		t.Fatalf("kube layers lost: %+v", report)
	}
	if !report.HasRequiredFailures() {
		t.Fatal("expected required failure")
	}
}

func TestKubernetesUnavailablePreservesProvider(t *testing.T) {
	c := &Checker{
		Provider: successProvider(),
		Kube:     fakeKube{err: fmt.Errorf("apiserver down")},
		SSH:      successSSH(),
	}
	report := c.Check(context.Background(), testNode())
	if report.Provider.State != StateOK {
		t.Fatalf("provider = %+v", report.Provider)
	}
	if report.Kubernetes.State != StateUnavailable || report.Labels.State != StateUnavailable {
		t.Fatalf("expected unavailable kube layers: %+v", report)
	}
	if !report.HasRequiredFailures() {
		t.Fatal("expected required failure")
	}
}

func TestLabelMismatchUsesTypedLabels(t *testing.T) {
	node := readyNode()
	node.Labels = map[string]string{"role": "other"}
	c := &Checker{
		Provider: successProvider(),
		Kube:     fakeKube{node: node, cilium: true},
		SSH:      successSSH(),
	}
	report := c.Check(context.Background(), testNode())
	if report.Labels.State != StateDrift {
		t.Fatalf("labels = %+v", report.Labels)
	}
	if report.HasRequiredFailures() {
		t.Fatal("label drift is not a required failure")
	}
}

func TestPrintHumanShowsUniformDrift(t *testing.T) {
	node := readyNode()
	node.Labels = map[string]string{
		"role":                             "other",
		"node.kubernetes.io/instance-type": "cx33",
	}
	declared := testNode()
	declared.Placement.ServerType = "cx23"
	declared.Labels = map[string]string{
		"role":                             "worker",
		"node.kubernetes.io/instance-type": "cx23",
		"homelab.sphr2k.io/ingress":        "true",
	}
	c := &Checker{
		Provider: fakeProvider{state: backend.State{
			Exists: true, ID: "1", Status: "running", IPv4: "203.0.113.10",
			Type: "cx33", Location: "fsn1", Image: "ubuntu-24.04",
		}},
		Kube: fakeKube{node: node, cilium: true},
		SSH:  successSSH(),
	}
	report := c.Check(context.Background(), declared)
	if report.Provider.State != StateDrift || report.Labels.State != StateDrift {
		t.Fatalf("provider=%s labels=%s", report.Provider.State, report.Labels.State)
	}
	if report.HasRequiredFailures() {
		t.Fatal("declaration drift is not a required failure")
	}
	var buf strings.Builder
	report.PrintHuman(&buf)
	out := buf.String()
	for _, want := range []string{
		"● WARNING",
		"Server",
		"Labels",
		"cx33 → cx23",
		"other → worker",
		"— → true",
		"instance-type",
		"ingress",
		"──",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	for _, old := range []string{"declaration mismatch", "(want", "▲", "◇", "┌", "└", "│"} {
		if strings.Contains(out, old) {
			t.Fatalf("legacy visual token %q still present:\n%s", old, out)
		}
	}
}

func TestJSONStdoutIsOnlyDocument(t *testing.T) {
	c := &Checker{
		Provider: successProvider(),
		Kube:     fakeKube{node: readyNode(), cilium: true},
		SSH:      successSSH(),
	}
	report := c.Check(context.Background(), testNode())
	var buf strings.Builder
	if err := report.PrintJSON(&buf); err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(buf.String()), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["schemaVersion"] != SchemaVersion {
		t.Fatalf("%v", decoded)
	}
}

func TestSSHStaysOKWhenCloudInitExitsNonZero(t *testing.T) {
	c := &Checker{
		Provider: successProvider(),
		Kube:     fakeKube{node: readyNode(), cilium: true},
		SSH:      fakeSSH{state: "degraded done", facts: successSSH().facts},
	}
	report := c.Check(context.Background(), testNode())
	if report.SSH.State != StateOK {
		t.Fatalf("ssh = %+v", report.SSH)
	}
	data, _ := report.SSH.Data.(sshData)
	if !data.Reachable {
		t.Fatalf("ssh data = %+v", data)
	}
	host, _ := report.Host.Data.(hostData)
	if host.CloudInit != "degraded done" {
		t.Fatalf("host cloud-init = %+v", host)
	}
}

func TestPrintHumanIsReadable(t *testing.T) {
	c := &Checker{
		Provider:        successProvider(),
		Kube:            fakeKube{node: readyNode(), cilium: true},
		SSH:             successSSH(),
		ExpectedKubelet: "1.34.3",
	}
	report := c.Check(context.Background(), testNode())
	var buf strings.Builder
	report.PrintHuman(&buf)
	out := buf.String()
	for _, want := range []string{
		"n2",
		"● READY",
		"hcloud · cattle · 2d",
		"Server",
		"power",
		"ssh",
		"ipv4",
		"running",
		"203.0.113.10",
		"type",
		"cx33",
		"location",
		"fsn1",
		"image",
		"ubuntu-24.04",
		"reachable",
		"Host",
		"uptime",
		"load",
		"0.10 0.08 0.05",
		"disk",
		"42%",
		"reboot",
		"cloud-init",
		"done",
		"Kubernetes",
		"state",
		"Ready",
		"192.168.200.2",
		"kubelet",
		"v1.34.3",
		"cpu",
		"8Gi",
		"memory",
		"containerd 2.1.3",
		"Labels",
		"role",
		"worker",
		"Workloads",
		"pods",
		"drainable",
		"replace",
		"Cilium",
		"──",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	for _, old := range []string{"┌", "└", "◇", "│"} {
		if strings.Contains(out, old) {
			t.Fatalf("legacy visual token %q still present:\n%s", old, out)
		}
	}
	if strings.Contains(out, "schemaVersion") || strings.Contains(out, "declaration") {
		t.Fatalf("still schema-shaped:\n%s", out)
	}
}

func TestPrintHumanNarrowKeepsDetailsReadable(t *testing.T) {
	c := &Checker{
		Provider:        successProvider(),
		Kube:            fakeKube{node: readyNode(), cilium: true},
		SSH:             successSSH(),
		ExpectedKubelet: "1.34.3",
	}
	report := c.Check(context.Background(), testNode())
	var buf strings.Builder
	report.PrintHumanWidth(&buf, 60)
	out := buf.String()
	for _, want := range []string{"n2", "Server", "Kubernetes", "kubelet", "Workloads"} {
		if !strings.Contains(out, want) {
			t.Fatalf("narrow output missing %q:\n%s", want, out)
		}
	}
}

func TestPrintLiveBuildsIncrementally(t *testing.T) {
	c := &Checker{
		Provider: successProvider(),
		Kube:     fakeKube{node: readyNode(), cilium: true},
		SSH:      successSSH(),
	}
	var buf strings.Builder
	report := c.PrintLive(context.Background(), testNode(), &buf)
	if report.HasRequiredFailures() {
		t.Fatalf("%+v", report)
	}
	if !strings.Contains(buf.String(), "Server") || !strings.Contains(buf.String(), "power") {
		t.Fatalf("live output:\n%s", buf.String())
	}
}

func TestProviderAbsentFailsRequired(t *testing.T) {
	c := &Checker{
		Provider: fakeProvider{state: backend.State{Exists: false}},
		Kube:     fakeKube{node: readyNode(), cilium: true},
	}
	report := c.Check(context.Background(), testNode())
	if report.Provider.State != StateFailed || report.SSH.State != StateSkipped {
		t.Fatalf("%+v", report)
	}
	if report.Host.State != StateSkipped {
		t.Fatalf("host = %+v", report.Host)
	}
	if !report.HasRequiredFailures() {
		t.Fatal("expected failure")
	}
}

func TestProviderTypeMismatchIsDrift(t *testing.T) {
	c := &Checker{
		Provider: fakeProvider{state: backend.State{
			Exists: true, ID: "1", Status: "running", IPv4: "203.0.113.10",
			Type: "cx22", Location: "fsn1", Image: "ubuntu-24.04",
		}},
		Kube: fakeKube{node: readyNode(), cilium: true},
		SSH:  successSSH(),
	}
	report := c.Check(context.Background(), testNode())
	if report.Provider.State != StateDrift {
		t.Fatalf("provider = %+v", report.Provider)
	}
	if report.HasRequiredFailures() {
		t.Fatal("type drift is not a required failure")
	}
}

func TestHostDiskFullFails(t *testing.T) {
	facts := successSSH().facts
	facts.DiskUsedPercent = 93
	c := &Checker{
		Provider: successProvider(),
		Kube:     fakeKube{node: readyNode(), cilium: true},
		SSH:      fakeSSH{state: "status: done", facts: facts},
	}
	report := c.Check(context.Background(), testNode())
	if report.Host.State != StateFailed {
		t.Fatalf("host = %+v", report.Host)
	}
	if !report.HasRequiredFailures() {
		t.Fatal("expected host disk failure")
	}
}

func TestWorkloadsUnmanagedFails(t *testing.T) {
	c := &Checker{
		Provider: successProvider(),
		Kube: fakeKube{
			node:   readyNode(),
			cilium: true,
			pods: []corev1.Pod{{
				ObjectMeta: metav1.ObjectMeta{Name: "orphan", Namespace: "default"},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			}},
		},
		SSH: successSSH(),
	}
	report := c.Check(context.Background(), testNode())
	if report.Workloads.State != StateFailed {
		t.Fatalf("workloads = %+v", report.Workloads)
	}
	data, _ := report.Workloads.Data.(workloadsData)
	if data.Unmanaged != 1 || data.ReplaceSafe {
		t.Fatalf("data = %+v", data)
	}
}

func TestNodePressureFails(t *testing.T) {
	node := readyNode()
	node.Status.Conditions = append(node.Status.Conditions, corev1.NodeCondition{
		Type: corev1.NodeMemoryPressure, Status: corev1.ConditionTrue,
	})
	c := &Checker{
		Provider: successProvider(),
		Kube:     fakeKube{node: node, cilium: true},
		SSH:      successSSH(),
	}
	report := c.Check(context.Background(), testNode())
	if report.Kubernetes.State != StateFailed {
		t.Fatalf("kubernetes = %+v", report.Kubernetes)
	}
}

func TestCiliumShowsPodDetails(t *testing.T) {
	ctrl := true
	c := &Checker{
		Provider: successProvider(),
		Kube: fakeKube{
			node:   readyNode(),
			cilium: true,
			pods: []corev1.Pod{{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "cilium-abc",
					Namespace:         "kube-system",
					CreationTimestamp: metav1.NewTime(time.Now().Add(-24 * time.Hour)),
					Labels:            map[string]string{"k8s-app": "cilium"},
					OwnerReferences:   []metav1.OwnerReference{{Kind: "DaemonSet", Controller: &ctrl}},
				},
				Status: corev1.PodStatus{
					Phase:             corev1.PodRunning,
					Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
					ContainerStatuses: []corev1.ContainerStatus{{RestartCount: 2}},
				},
			}},
		},
		SSH: successSSH(),
	}
	report := c.Check(context.Background(), testNode())
	data, _ := report.Cilium.Data.(meshData)
	if !data.Ready || data.Pod != "cilium-abc" || data.Restarts != 2 || data.Overlay != "10.244.2.0/24" {
		t.Fatalf("cilium = %+v", data)
	}
}
