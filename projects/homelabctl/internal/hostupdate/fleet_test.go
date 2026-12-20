package hostupdate

import (
	"encoding/json"
	"testing"
	"time"
)

func TestPermitBoundToBothBoots(t *testing.T) {
	now := time.Now()
	cp, worker := nodeInfo{}, nodeInfo{}
	for _, n := range []*nodeInfo{&cp, &worker} {
		if err := json.Unmarshal([]byte(`{"metadata":{"uid":"one","annotations":{}},"status":{"nodeInfo":{"bootID":"aaaaaaaa-1111-2222-3333-444444444444","kubeletVersion":"v1.34.3+k3s1"},"conditions":[{"type":"Ready","status":"True"}]}}`), n); err != nil {
			t.Fatal(err)
		}
	}
	worker.Metadata.UID = "two"
	worker.Metadata.Labels = map[string]string{ownerKey: worker.Status.NodeInfo.BootID}
	worker.Spec.Unschedulable = true
	s, w := Release{Image: "server", Sequence: 4}, Release{Image: "worker", Sequence: 4}
	cp.Metadata.Annotations[prefix+"confirmed"] = encoded(cp.proof(s))
	p := permit{cp.proof(s), w, worker.Metadata.UID, worker.Status.NodeInfo.BootID, now.Add(time.Minute)}
	if !p.allows(cp, worker, s, w, now) {
		t.Fatal("valid permit")
	}
	other := cp
	other.Status.NodeInfo.BootID = "bbbbbbbb-1111-2222-3333-444444444444"
	if p.allows(other, worker, s, w, now) || p.allows(cp, worker, s, w, p.Until) {
		t.Fatal("stale confirmation")
	}
	wrong := s
	wrong.Image = "same-version-other-os"
	if p.allows(cp, worker, wrong, w, now) {
		t.Fatal("wrong OS")
	}
	worker.Spec.Unschedulable = false
	if p.allows(cp, worker, s, w, now) {
		t.Fatal("not drained")
	}
}
func TestRoleIndependentOfHardware(t *testing.T) {
	for _, model := range []string{"generic", "rpi4"} {
		topo := Topology{Minor: "1.34", Name: "control", Role: "server", Model: model, Server: "control", ServerModel: model}
		if !topo.valid() {
			t.Fatal(model)
		}
		topo.Name = "compute"
		topo.Role = "agent"
		if !topo.valid() {
			t.Fatal(model)
		}
		topo.Name = topo.Server
		if topo.valid() {
			t.Fatal("worker impersonating server")
		}
	}
}

func TestVersionSteps(t *testing.T) {
	for next, ok := range map[string]bool{"v1.34.3+k3s1": true, "v1.35.0+k3s1": true, "v1.36.0+k3s1": false, "v1.34.2+k3s1": false, "latest": false} {
		if allowedVersion("v1.34.3+k3s1", next) != ok {
			t.Fatal(next)
		}
	}
}
