package host

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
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

func (i Inventory) registrationLabels(id string) string {
	labels := i.placement(id)
	var lines []string
	for _, k := range slices.Sorted(maps.Keys(labels)) {
		lines = append(lines, "- "+k+"="+labels[k])
	}
	return strings.Join(lines, "\n              ")
}

func placementCommand(root, config *string, timeout *time.Duration) *cobra.Command {
	return &cobra.Command{Use: "placement diff|apply", Short: "Reconcile node labels and bundled k3s component placement", ValidArgs: []string{"diff", "apply"}, Args: cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs), RunE: func(cmd *cobra.Command, args []string) error {
		path := *config
		if !filepath.IsAbs(path) {
			path = filepath.Join(*root, path)
		}
		i, err := Load(path)
		if err != nil {
			return err
		}
		file, err := cmd.Flags().GetString("kubeconfig")
		if err != nil {
			return err
		}
		rules := clientcmd.NewDefaultClientConfigLoadingRules()
		rules.ExplicitPath = file
		raw, err := rules.Load()
		if err != nil {
			return err
		}
		if raw.CurrentContext != i.Cluster.Context {
			return fmt.Errorf("unexpected cluster context")
		}
		cfg, err := clientcmd.NewDefaultClientConfig(*raw, &clientcmd.ConfigOverrides{}).ClientConfig()
		if err != nil {
			return err
		}
		if cfg.Host != "https://"+i.Cluster.API+":6443" || cfg.Insecure {
			return fmt.Errorf("unexpected cluster endpoint")
		}
		client, err := kubernetes.NewForConfig(cfg)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), *timeout)
		defer cancel()
		return i.reconcilePlacement(ctx, client, args[0] == "apply", cmd.OutOrStdout())
	}}
}

func (i Inventory) reconcilePlacement(ctx context.Context, c kubernetes.Interface, apply bool, out io.Writer) error {
	nodes := c.CoreV1().Nodes()
	for _, id := range slices.Sorted(maps.Keys(i.Hosts.Nodes)) {
		n, err := nodes.Get(ctx, id, metav1.GetOptions{})
		if err != nil {
			return err
		}
		want := i.placement(id)
		delta := map[string]any{}
		for _, k := range []string{roleLabel, ingressLabel, storageLabel} {
			v, ok := n.Labels[k]
			if w, keep := want[k]; keep && w != v {
				delta[k] = w
			} else if !keep && ok {
				delta[k] = nil
			}
		}
		if len(delta) == 0 {
			continue
		}
		fmt.Fprintf(out, "node/%s %v\n", id, delta)
		if apply {
			patch, err := json.Marshal(map[string]any{"metadata": map[string]any{"resourceVersion": n.ResourceVersion, "labels": delta}})
			if err != nil {
				return err
			}
			if _, err = nodes.Patch(ctx, id, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
				return err
			}
		}
	}
	// k3s owns these Deployments. Only manage the role selector.
	ds := c.AppsV1().Deployments("kube-system")
	for _, name := range []string{"coredns", "metrics-server"} {
		role := "worker"
		if name == "coredns" {
			role = "control-plane"
		}
		d, err := ds.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if d.Spec.Template.Spec.NodeSelector[roleLabel] == role {
			continue
		}
		fmt.Fprintf(out, "deployment/%s %s\n", name, role)
		if apply {
			patch, err := json.Marshal(map[string]any{"metadata": map[string]string{"resourceVersion": d.ResourceVersion}, "spec": map[string]any{"template": map[string]any{"spec": map[string]any{"nodeSelector": map[string]string{roleLabel: role}}}}})
			if err != nil {
				return err
			}
			if _, err = ds.Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
				return err
			}
		}
	}
	return nil
}
