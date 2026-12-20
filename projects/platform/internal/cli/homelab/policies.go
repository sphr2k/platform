package homelab

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/spf13/cobra"
	api "github.com/sphr2k/platform/projects/platform/api/v1alpha1"
	"github.com/sphr2k/platform/projects/platform/internal/host"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/clientcmd"
)

func describePlatform(s *commandState, load func() (host.Inventory, error), kind string) *cobra.Command {
	return &cobra.Command{Use: kind, Short: "Read " + kind + " state from Kubernetes", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		inv, err := load()
		if err != nil {
			return err
		}
		rules := clientcmd.NewDefaultClientConfigLoadingRules()
		rules.ExplicitPath = s.kubeconfig
		raw, err := rules.Load()
		if err != nil {
			return err
		}
		if inv.Cluster == nil || raw.CurrentContext != inv.Cluster.Context {
			return fmt.Errorf("kubeconfig context does not match inventory")
		}
		cfg, err := clientcmd.NewDefaultClientConfig(*raw, &clientcmd.ConfigOverrides{}).ClientConfig()
		if err != nil {
			return err
		}
		if cfg.Host != "https://"+inv.Cluster.API+":6443" {
			return fmt.Errorf("API server does not match inventory")
		}
		client, err := dynamic.NewForConfig(cfg)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), s.timeout)
		defer cancel()
		return reportPlatform(ctx, client, cmd.OutOrStdout(), kind)
	}}
}

func reportPlatform(ctx context.Context, client dynamic.Interface, out io.Writer, kind string) error {
	var read dynamic.ResourceInterface
	name := "default"
	switch kind {
	case "operator":
		name = "platform-operator"
		read = client.Resource(schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "daemonsets"}).Namespace(name)
	case "updates":
		read = client.Resource(api.GroupVersion.WithResource("nodeupdatepolicies"))
	case "imageguard":
		read = client.Resource(api.GroupVersion.WithResource("imageguardpolicies"))
	default:
		return fmt.Errorf("unknown resource %q", kind)
	}
	obj, err := read.Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		fmt.Fprintf(out, "%s unavailable (resource or API missing)\n", kind)
		return nil
	}
	if err != nil {
		return err
	}
	switch kind {
	case "operator":
		var ds struct {
			Status struct {
				Desired int32 `json:"desiredNumberScheduled"`
				Ready   int32 `json:"numberReady"`
				Updated int32 `json:"updatedNumberScheduled"`
			} `json:"status"`
		}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &ds); err != nil {
			return err
		}
		fmt.Fprintf(out, "operator pods ready %d/%d updated %d\n", ds.Status.Ready, ds.Status.Desired, ds.Status.Updated)
	case "imageguard":
		var p api.ImageGuardPolicy
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &p); err != nil {
			return err
		}
		fmt.Fprintf(out, "desired mode %s generation %d signers %d exceptions %d\nnode enforcement unknown\n", p.Spec.Mode, p.Generation, len(p.Spec.Signers), len(p.Spec.Unsigned))
	case "updates":
		var p api.NodeUpdatePolicy
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &p); err != nil {
			return err
		}
		fmt.Fprintf(out, "enabled %t kairos %s kubernetes %s\n", p.Spec.Enabled, p.Spec.Kairos, p.Spec.Kubernetes)
		st := p.Status
		if st.ObservedGeneration == 0 || st.ObservedGeneration != p.Generation {
			fmt.Fprintf(out, "pending generation %d observed %d\n", p.Generation, st.ObservedGeneration)
		}
		if st.TargetRelease != "" {
			fmt.Fprintln(out, "target", st.TargetRelease)
		}
		if a := st.Active; a != nil {
			fmt.Fprintln(out, "grant", a.NodeUID, a.Digest, "expires", a.ExpiresAt.UTC().Format(time.RFC3339))
		}
		for _, n := range slices.Sorted(maps.Keys(st.Nodes)) {
			v := st.Nodes[n]
			fmt.Fprintln(out, n, v.Release, v.K3sVersion, v.Digest, "sequence", v.ConfirmedSequence)
		}
		for _, c := range st.Conditions {
			fmt.Fprintln(out, c.Type, c.Status, c.Reason, c.Message)
		}
	}
	return nil
}
