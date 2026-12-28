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
	// locationLabel keeps ordinary pods at home. streamingLabel is where video leaves the cluster.
	locationLabel  = "platform.sphr2k.io/location"
	streamingLabel = "platform.sphr2k.io/streaming"
)

func (i Inventory) placement(id string) map[string]string {
	n := i.Hosts.Nodes[id]
	// The label says where ordinary pods run, not what k3s runs there.
	labels := map[string]string{roleLabel: "worker", locationLabel: "home"}
	if n.OCI != nil {
		labels[locationLabel], labels[streamingLabel] = "oci", "true"
	}
	if len(n.Taints) > 0 {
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

// registrationLabels are the labels for the k3s configuration.
func (i Inventory) registrationLabels(id string) string {
	labels := i.placement(id)
	var items []string
	for _, k := range slices.Sorted(maps.Keys(labels)) {
		items = append(items, k+"="+labels[k])
	}
	return list(items)
}

// list writes plain words as a YAML list in one line.
func list(items []string) string {
	var quoted []string
	for _, item := range items {
		quoted = append(quoted, `"`+item+`"`)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}
