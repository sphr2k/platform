package inventory

import (
	"testing"
	"time"
)

func TestRoleWindows(t *testing.T) {
	w := Window{"Europe/Berlin", "03:00", "04:00"}
	now := time.Date(2026, 12, 20, 2, 0, 0, 0, time.UTC)
	if !w.Contains(now, true) || w.Contains(now, false) || !w.Contains(now.Add(time.Hour), false) || w.Contains(now.Add(time.Hour), true) {
		t.Fatal("role separation")
	}
	s := Spec{Platform: &Platform{OS: Distribution{"leap", "16.1"}, Kubernetes: Distribution{Distribution: "k3s"}, Updates: Updates{Window: w}}, Cluster: &Cluster{Name: "demo", Context: "demo", API: "192.168.10.1", GitOps: GitOps{Repository: "repo", Revision: "main"}}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	s.Platform.Updates.Window.Worker = "03:10"
	if s.Validate() == nil {
		t.Fatal("overlapping windows")
	}
	s.Platform.Updates.Window = w
	s.Platform.OS.Version = "16.1.0"
	if s.Validate() == nil {
		t.Fatal("patch is not a minor")
	}
}
