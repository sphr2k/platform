package nri

import (
	"github.com/containerd/nri/pkg/api"
	"github.com/sphr2k/platform/projects/platform/internal/agent/peer"
	"sync/atomic"
	"testing"
)

func TestRequiredHook(t *testing.T) {
	p := Plugin{Executable: "/usr/lib/platform-agent", Peers: &peer.Registry{}}
	a, _, err := p.CreateContainer(t.Context(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := &api.ValidateContainerAdjustmentRequest{Adjust: a}
	if err = p.ValidateContainerAdjustment(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	a.Hooks.CreateRuntime[0].Args[1] = "--version"
	if p.ValidateContainerAdjustment(t.Context(), req) == nil {
		t.Fatal("modified hook")
	}
	if p.ValidateContainerAdjustment(t.Context(), nil) == nil {
		t.Fatal("missing hook")
	}
}

func TestPluginTracksContainers(t *testing.T) {
	r := &peer.Registry{}
	p := Plugin{Executable: "/usr/lib/platform-agent", Connected: &atomic.Bool{}, Peers: r}
	pod := &api.PodSandbox{Id: "pod", Namespace: peer.Operator.Namespace}
	c := &api.Container{Id: "one", PodSandboxId: "pod", Name: peer.Operator.Name}
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{pod}, []*api.Container{c}); err != nil {
		t.Fatal(err)
	}
	if got, ok := r.Get("one"); !ok || got != peer.Operator {
		t.Fatalf("after synchronize: %+v", got)
	}
	if _, _, err := p.CreateContainer(t.Context(), pod, &api.Container{Id: "two", Name: "other"}); err != nil {
		t.Fatal(err)
	}
	if got, ok := r.Get("two"); !ok || got != (peer.Container{Namespace: peer.Operator.Namespace, Name: "other"}) {
		t.Fatalf("after create: %+v", got)
	}
	if err := p.RemoveContainer(t.Context(), pod, c); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Get("one"); ok {
		t.Fatal("removed container is still known")
	}
}
