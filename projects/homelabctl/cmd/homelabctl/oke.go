package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	ocibackend "github.com/sphr2k/platform/projects/homelabctl/internal/backend/oci"
	"github.com/sphr2k/platform/projects/homelabctl/internal/cloudinit"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/credentials"
	"k8s.io/client-go/tools/clientcmd"
)

func newApplyOKECommand(state *commandState) *cobra.Command {
	return &cobra.Command{
		Use: "oke", Short: "Create or resume the declared OKE Basic cluster and native worker",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if state.kubeconfig == "" {
				return fmt.Errorf("apply oke requires --kubeconfig for the new cluster")
			}
			if existing, err := clientcmd.LoadFromFile(state.kubeconfig); err == nil {
				if existing.CurrentContext != "homelab-oke" {
					return fmt.Errorf("refusing to overwrite a kubeconfig for another cluster")
				}
			} else if !os.IsNotExist(err) {
				return fmt.Errorf("read existing kubeconfig: %w", err)
			}
			platform, err := config.LoadFile(state.platformFile)
			if err != nil {
				return err
			}
			targetName := "oke"
			target, ok := platform.TargetConfig(targetName)
			if !ok || target.OCI == nil {
				return fmt.Errorf("target %s has no OCI cluster configuration", targetName)
			}
			worker := target.OCI.Worker
			if worker == nil {
				for i := range platform.Nodes {
					if platform.Nodes[i].Provider == config.ProviderOCI {
						if worker != nil {
							return fmt.Errorf("apply oke requires exactly one declared OCI worker")
						}
						worker = &platform.Nodes[i]
					}
				}
			}
			if worker == nil {
				return fmt.Errorf("no OCI worker declared")
			}
			userData, err := cloudinit.NewNodeRenderer(os.DirFS(state.repoRoot)).RenderOKE(*worker)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), state.timeout)
			defer cancel()
			values, err := credentials.DefaultResolver().OCI(ctx, worker.ProviderCredentials.DopplerSecret)
			if err != nil {
				return err
			}
			provider, err := ocibackend.NewOKE(ocibackend.Credentials{TenancyOCID: values.TenancyOCID, CompartmentOCID: values.CompartmentOCID, UserOCID: values.UserOCID, Fingerprint: values.Fingerprint, PrivateKey: values.PrivateKey, PrivateKeyPassword: values.PrivateKeyPassword, Region: values.Region})
			if err != nil {
				return err
			}
			log := func(format string, args ...any) { fmt.Fprintf(cmd.ErrOrStderr(), format+"\n", args...) }
			cluster, err := provider.EnsureControlPlane(ctx, target, log)
			if err != nil {
				return err
			}
			pool, err := provider.EnsureWorker(ctx, cluster, *worker, userData, log)
			if err != nil {
				return err
			}
			if err = provider.EnsureFabrikGateway(ctx, cluster, pool, target); err != nil {
				return err
			}
			data, err := provider.Kubeconfig(ctx, *cluster.Id)
			if err != nil {
				return err
			}
			kubeconfig, err := clientcmd.Load(data)
			if err != nil {
				return err
			}
			current := kubeconfig.Contexts[kubeconfig.CurrentContext]
			if current == nil {
				return fmt.Errorf("OKE kubeconfig has no current context")
			}
			delete(kubeconfig.Contexts, kubeconfig.CurrentContext)
			kubeconfig.Contexts["homelab-oke"] = current
			kubeconfig.CurrentContext = "homelab-oke"
			data, err = clientcmd.Write(*kubeconfig)
			if err != nil {
				return err
			}
			if err = os.MkdirAll(filepath.Dir(state.kubeconfig), 0700); err != nil {
				return err
			}
			if err = os.WriteFile(state.kubeconfig, data, 0600); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "OKE cluster ready: %s\nKubeconfig: %s\n", *cluster.Id, state.kubeconfig)
			return nil
		},
	}
}
