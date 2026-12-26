package host

import (
	"maps"
	"slices"
	"strings"
)

const (
	roleLabel    = "platform.sphr2k.io/role"
	ingressLabel = "platform.sphr2k.io/ingress"
	storageLabel = "platform.sphr2k.io/storage-lvm"
)

func (i Inventory) placement(id string) map[string]string {
	n := i.Hosts.Nodes[id]
	labels := map[string]string{roleLabel: "worker"}
	if n.Role == "server" {
		labels[roleLabel] = "control-plane"
	}
	if i.Gateway.Worker == id {
		labels[ingressLabel] = "true"
	}
	if n.LVM != nil {
		labels[storageLabel] = "true"
	}
	return labels
}

// registrationLabels is a YAML list in one line, for the k3s configuration.
func (i Inventory) registrationLabels(id string) string {
	labels := i.placement(id)
	var items []string
	for _, k := range slices.Sorted(maps.Keys(labels)) {
		items = append(items, `"`+k+"="+labels[k]+`"`)
	}
	return "[" + strings.Join(items, ", ") + "]"
}
