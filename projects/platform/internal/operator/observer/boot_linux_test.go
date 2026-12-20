package observer

import (
	"testing"

	"github.com/google/uuid"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
	corev1 "k8s.io/api/core/v1"
)

func TestCheckBoot(t *testing.T) {
	node := new(corev1.Node)
	host := protocol.Status{BootID: uuid.New()}
	for _, id := range []string{"", uuid.Nil.String(), uuid.NewString(), host.BootID.String()} {
		node.Status.NodeInfo.BootID = id
		if (CheckBoot(node, host) == nil) != (id == host.BootID.String()) {
			t.Fatalf("unexpected match for %q", id)
		}
	}
}
