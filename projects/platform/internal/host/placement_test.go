package host

import (
	"io"
	"reflect"
	"testing"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestPlacementReconciliation(t *testing.T) {
	var i Inventory
	i.Hosts.Nodes = map[string]Node{"server": {Role: "server"}, "worker": {Role: "agent", LVM: &VolumeGroup{}}}
	i.Gateway.Worker = "worker"
	if got := i.registrationLabels("worker"); got != "- platform.sphr2k.io/ingress=true\n              - platform.sphr2k.io/role=worker\n              - platform.sphr2k.io/storage-lvm=true" {
		t.Fatal(got)
	}
	c := fake.NewClientset(&core.Node{ObjectMeta: meta.ObjectMeta{Name: "server", Labels: map[string]string{ingressLabel: "true", "keep": "me"}}}, &core.Node{ObjectMeta: meta.ObjectMeta{Name: "worker"}}, &apps.Deployment{ObjectMeta: meta.ObjectMeta{Name: "coredns", Namespace: "kube-system"}}, &apps.Deployment{ObjectMeta: meta.ObjectMeta{Name: "metrics-server", Namespace: "kube-system"}})
	for _, apply := range []bool{false, true, true} {
		if err := i.reconcilePlacement(t.Context(), c, apply, io.Discard); err != nil {
			t.Fatal(err)
		}
		if !apply && len(c.Actions()) != 4 {
			t.Fatal("diff wrote to cluster")
		}
		c.ClearActions()
	}
	n, err := c.CoreV1().Nodes().Get(t.Context(), "server", meta.GetOptions{})
	if err != nil || !reflect.DeepEqual(n.Labels, map[string]string{roleLabel: "control-plane", "keep": "me"}) {
		t.Fatal(n, err)
	}
}
