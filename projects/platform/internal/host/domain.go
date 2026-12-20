package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
)

func (i Inventory) ControlPlaneName() (string, error) {
	for name, n := range i.Hosts.Nodes {
		if n.Role == "server" {
			return name, nil
		}
	}
	return "", errors.New("missing control plane")
}

func ClusterStatusCommand(load func() (Inventory, error), timeout *time.Duration) *cobra.Command {
	var known string
	c := &cobra.Command{Use: "cluster", Short: "Check API health, nodes and Argo CD handoff", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		inv, err := load()
		if err != nil {
			return err
		}
		name, err := inv.ControlPlaneName()
		if err != nil {
			return err
		}
		n := inv.Hosts.Nodes[name]
		if known == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			known = filepath.Join(home, ".ssh", "known_hosts")
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), *timeout)
		defer cancel()
		run, err := connect(ctx, n, inv.Hosts.Defaults.SSH, known)
		if err != nil {
			return err
		}
		if _, err = run(preflight(name, n), nil); err != nil {
			return err
		}
		for _, query := range []string{"get --raw=/readyz", "get nodes", "get crd applications.argoproj.io --ignore-not-found -o name", "-n argocd get application.argoproj.io homelab-root --ignore-not-found"} {
			result, err := run("k3s kubectl "+query, nil)
			if err != nil {
				return err
			}
			if result == "" {
				fmt.Fprintln(cmd.OutOrStdout(), "Argo CD handoff pending")
				return nil
			}
			fmt.Fprintln(cmd.OutOrStdout(), result)
		}
		return nil
	}}
	c.Flags().StringVar(&known, "known-hosts", "", "Verified OpenSSH host key file")
	return c
}
