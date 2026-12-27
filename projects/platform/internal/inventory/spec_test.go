package inventory

import (
	"testing"
)

func TestSpec(t *testing.T) {
	w := Window{Timezone: "Europe/Berlin", Nodes: "03:00"}
	s := Spec{Platform: &Platform{OS: Distribution{"leap", "16.1"}, Kubernetes: Kubernetes{Image: Image{"k3s", "v1.35.1-k3s1", ""}}, Updates: Updates{Window: w}}, Cluster: &Cluster{Name: "demo", Context: "demo", API: "192.168.10.1", GitOps: GitOps{Repository: "repo", Revision: "main"}}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := s.Platform.KubernetesMinor(); got != "1.35" {
		t.Fatal(got)
	}
	s.Platform.Updates.Window.Nodes = "3 am"
	if s.Validate() == nil {
		t.Fatal("invalid window")
	}
	s.Platform.Updates.Window = w
	s.Platform.OS.Version = "16.1.0"
	if s.Validate() == nil {
		t.Fatal("patch is not a minor")
	}
}
