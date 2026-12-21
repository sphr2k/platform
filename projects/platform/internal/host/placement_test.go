package host

import "testing"

func TestRegistrationLabels(t *testing.T) {
	var i Inventory
	i.Hosts.Nodes = map[string]Node{"server": {Role: "server"}, "worker": {Role: "agent", LVM: &VolumeGroup{}}}
	i.Gateway.Worker = "worker"
	if got := i.registrationLabels("worker"); got != "- platform.sphr2k.io/ingress=true\n              - platform.sphr2k.io/role=worker\n              - platform.sphr2k.io/storage-lvm=true" {
		t.Fatal(got)
	}
	if got := i.registrationLabels("server"); got != "- platform.sphr2k.io/role=control-plane" {
		t.Fatal(got)
	}
}
