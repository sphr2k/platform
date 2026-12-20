package nri

import (
	"github.com/containerd/nri/pkg/api"
	"testing"
)

func TestRequiredHook(t *testing.T) {
	p := Plugin{Executable: "/usr/lib/platform-agent"}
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
