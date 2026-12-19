package node

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func newReplacer(p *memProvider, e *memEnroll, k *memKube) *Replacer {
	return &Replacer{
		Creator: *newCreator(p, e, k, memSSH{}),
		Drain:   func(context.Context, string) error { return nil },
		IsTTY:   false,
	}
}

func TestReplaceRequiresYesWithoutTTY(t *testing.T) {
	p := &memProvider{state: backend.State{Exists: true, ID: "1", IPv4: "203.0.113.9"}}
	r := newReplacer(p, &memEnroll{}, &memKube{})
	_, err := r.Replace(context.Background(), cattle(), false)
	if err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("err = %v", err)
	}
	if p.deleted != 0 {
		t.Fatal("must not delete without confirmation")
	}
}

func TestReplaceConfirmExactName(t *testing.T) {
	if err := ConfirmName("n1", strings.NewReader("n1\n"), io.Discard, true, false); err != nil {
		t.Fatal(err)
	}
	if err := ConfirmName("n1", strings.NewReader("nope\n"), io.Discard, true, false); err == nil {
		t.Fatal("expected refusal")
	}
	if err := ConfirmName("n1", strings.NewReader(""), io.Discard, true, false); err == nil {
		t.Fatal("expected EOF refusal")
	}
	if err := ConfirmName("n1", nil, io.Discard, false, false); err == nil {
		t.Fatal("expected --yes required")
	}
	if err := ConfirmName("n1", nil, io.Discard, false, true); err != nil {
		t.Fatal(err)
	}
}

func TestReplaceDoesNotDeleteAfterFailedDrain(t *testing.T) {
	p := &memProvider{state: backend.State{Exists: true, ID: "1", IPv4: "203.0.113.9"}}
	e := &memEnroll{}
	r := newReplacer(p, e, &memKube{node: readyNodeObj("homelab-node-2", "192.168.200.2", cattle().Labels)})
	r.Drain = func(context.Context, string) error { return fmt.Errorf("pdb") }
	_, err := r.Replace(context.Background(), cattle(), true)
	if err == nil || !strings.Contains(err.Error(), "pdb") {
		t.Fatalf("err = %v", err)
	}
	if p.deleted != 0 || e.prepares != 0 {
		t.Fatalf("delete=%d enroll=%d", p.deleted, e.prepares)
	}
}

func TestReplacePetTouchesNothing(t *testing.T) {
	p := &memProvider{state: backend.State{Exists: true, ID: "1"}}
	e := &memEnroll{}
	k := &memKube{}
	r := newReplacer(p, e, k)
	node := cattle()
	node.Lifecycle = config.LifecyclePet
	_, err := r.Replace(context.Background(), node, true)
	if err == nil || !strings.Contains(err.Error(), "pet") {
		t.Fatalf("err = %v", err)
	}
	if p.deleted != 0 || e.prepares != 0 || k.cordoned != 0 {
		t.Fatal("pet replace must not mutate")
	}
}

func TestReplaceFailForwardAfterProviderDelete(t *testing.T) {
	p := &memProvider{state: backend.State{Exists: true, ID: "1", IPv4: "203.0.113.9"}, createErr: fmt.Errorf("create failed")}
	e := &memEnroll{}
	k := &memKube{node: readyNodeObj("homelab-node-2", "192.168.200.2", cattle().Labels), cilium: true}
	r := newReplacer(p, e, k)
	_, err := r.Replace(context.Background(), cattle(), true)
	if err == nil || !strings.Contains(err.Error(), "node create homelab-node-2") {
		t.Fatalf("err = %v", err)
	}
	if p.deleted != 1 {
		t.Fatalf("deleted = %d", p.deleted)
	}
}

type replaceMemProvider struct {
	*memProvider
	replaced int
}

func (p *replaceMemProvider) ReplaceInstance(_ context.Context, node config.Node, userData string) (backend.CreateResult, error) {
	p.replaced++
	p.userData = userData
	p.state = backend.State{Exists: true, ID: "ocid1.instance.new", IPv4: "203.0.113.11", Type: node.Placement.ServerType, Location: node.Placement.Location, Image: node.Image.Name, Status: "RUNNING"}
	return backend.CreateResult{ProviderID: "oci://ocid1.instance.new", PublicIPv4: "203.0.113.11"}, nil
}

func TestReplaceUsesOneOpenTofuInstanceReplacementAfterDrain(t *testing.T) {
	node := ociNodeForNodeTests()
	base := &memProvider{state: backend.State{Exists: true, ID: "ocid1.instance.old", IPv4: "203.0.113.9", Type: node.Placement.ServerType, Location: node.Placement.Location, Image: node.Image.Name, Status: "running"}}
	provider := &replaceMemProvider{memProvider: base}
	enroll := &memEnroll{}
	kube := &memKube{
		node:  readyNodeObj(node.Name, "192.0.2.10", node.Labels),
		ready: readyNodeObj(node.Name, "192.0.2.11", node.Labels), readyAfterGets: 2, cilium: true,
	}
	creator := newCreator(base, enroll, kube, memSSH{})
	creator.Provider = provider
	drained := false
	r := &Replacer{Creator: *creator, Drain: func(context.Context, string) error { drained = true; return nil }}
	got, err := r.Replace(context.Background(), node, true)
	if err != nil {
		t.Fatal(err)
	}
	if !drained || provider.replaced != 1 || provider.deleted != 0 || len(provider.created) != 0 {
		t.Fatalf("drained=%t replaced=%d deleted=%d created=%v", drained, provider.replaced, provider.deleted, provider.created)
	}
	if got.ProviderID != "oci://ocid1.instance.new" || provider.userData == "" || kube.deleted != 1 {
		t.Fatalf("replacement result = %#v, userdata=%t nodeDeleted=%d hostApplies=%d", got, provider.userData != "", kube.deleted, enroll.prepares)
	}
}

func TestReplaceSuccessOrder(t *testing.T) {
	p := &memProvider{state: backend.State{Exists: true, ID: "1", IPv4: "203.0.113.9"}}
	e := &memEnroll{}
	k := &memKube{
		node:           readyNodeObj("homelab-node-2", "192.168.200.2", map[string]string{"homelab.sphr2k.io/location": "cloud"}),
		ready:          readyNodeObj("homelab-node-2", "192.168.200.2", map[string]string{"homelab.sphr2k.io/location": "cloud"}),
		readyAfterGets: 4,
		cilium:         true,
	}
	var order []string
	r := newReplacer(p, e, k)
	r.Drain = func(context.Context, string) error {
		order = append(order, "drain")
		return nil
	}
	origDelete := p.deleted
	_ = origDelete
	got, err := r.Replace(context.Background(), cattle(), true)
	if err != nil {
		t.Fatal(err)
	}
	if got.PreviousProviderID != "1" || got.ProviderID != "42" {
		t.Fatalf("got %#v", got)
	}
	if order[0] != "drain" {
		t.Fatalf("order = %v", order)
	}
	if p.deleted != 1 || k.deleted != 1 {
		t.Fatalf("provider deleted=%d kube deleted=%d", p.deleted, k.deleted)
	}
}

func TestReplaceLostNodeSkipsDrainAndForceDeletesStalePods(t *testing.T) {
	node := cattle()
	p := &memProvider{state: backend.State{Exists: true, ID: "1", IPv4: "203.0.113.9"}}
	e := &memEnroll{}
	k := &memKube{
		node: &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: node.Name},
			Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionUnknown}}},
		},
		pods:           []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Namespace: "argocd", Name: "controller"}}},
		ready:          readyNodeObj(node.Name, "192.168.200.2", node.Labels),
		readyAfterGets: 3,
		cilium:         true,
	}
	r := newReplacer(p, e, k)
	progress := &recordingProgress{}
	r.Progress = progress
	r.Drain = func(context.Context, string) error { return fmt.Errorf("drain must not run") }

	if _, err := r.Replace(context.Background(), node, true); err != nil {
		t.Fatal(err)
	}
	if p.deleted != 1 || strings.Join(k.forceDeleted, ",") != "argocd/controller" {
		t.Fatalf("provider deleted=%d force deleted=%v", p.deleted, k.forceDeleted)
	}
	if got, want := progress.events, []string{
		"start detect", "succeed detect", "skip drain", "start delete-provider", "succeed delete-provider",
		"start remove-stale-pods", "succeed remove-stale-pods", "start delete-stale-node", "succeed delete-stale-node",
		"start wait-replacement", "succeed wait-replacement", "start host-config", "succeed host-config", "start wait-kubernetes", "succeed wait-kubernetes",
		"start wait-dataplane", "succeed wait-dataplane",
	}; !slices.Equal(got, want) {
		t.Fatalf("phase order = %v, want %v", got, want)
	}
}

func TestConfirmWritesPrompt(t *testing.T) {
	var out bytes.Buffer
	if err := ConfirmName("n1", strings.NewReader("n1\n"), &out, true, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "n1") {
		t.Fatalf("prompt = %q", out.String())
	}
}
