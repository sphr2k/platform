// Package observer compares independent Kubernetes and host observations.
package observer

import (
	"fmt"
	"github.com/google/uuid"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
	corev1 "k8s.io/api/core/v1"
)

func CheckBoot(node *corev1.Node, host protocol.Status) error {
	id, err := uuid.Parse(node.Status.NodeInfo.BootID)
	if err != nil || id == uuid.Nil || id != host.BootID {
		return fmt.Errorf("host boot ID does not match Node %s", node.Name)
	}
	return nil
}
