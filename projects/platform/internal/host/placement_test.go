package host

import "testing"

func TestRegistrationLabels(t *testing.T) {
	var i Inventory
	i.Hosts.Nodes = map[string]Node{"server": {Role: Server, Taints: []string{"dedicated:NoSchedule"}}, "worker": {Role: Server, LVM: &VolumeGroup{}}}
	i.Gateway.Worker = "worker"
	if got := i.registrationLabels("worker"); got != `["platform.sphr2k.io/ingress=true", "platform.sphr2k.io/location=home", "platform.sphr2k.io/role=worker", "platform.sphr2k.io/storage-lvm=true"]` {
		t.Fatal(got)
	}
	if got := i.registrationLabels("server"); got != `["platform.sphr2k.io/location=home", "platform.sphr2k.io/role=control-plane"]` {
		t.Fatal(got)
	}
}
