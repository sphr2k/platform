package homelab

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"

	"github.com/spf13/cobra"
	"github.com/sphr2k/platform/projects/platform/internal/host"
)

func newHomelabCommand(s *commandState) *cobra.Command {
	domain := &cobra.Command{Use: "homelab", Short: "Manage the local Kairos cluster"}
	load := func() (host.Inventory, error) {
		path := s.platformFile
		if !filepath.IsAbs(path) {
			path = filepath.Join(s.repoRoot, path)
		}
		return host.Load(path)
	}
	group := func(verb string, children ...*cobra.Command) {
		c := &cobra.Command{Use: verb, Args: cobra.NoArgs}
		c.AddCommand(children...)
		domain.AddCommand(c)
	}
	inspect := func(use string, args cobra.PositionalArgs) *cobra.Command {
		return &cobra.Command{Use: use, Short: "Inspect inventory without contacting the cluster", Args: args, RunE: func(cmd *cobra.Command, args []string) error {
			inv, err := load()
			if err != nil {
				return err
			}
			names := slices.Sorted(maps.Keys(inv.Hosts.Nodes))
			if len(args) > 0 {
				names = args
			}
			for _, name := range names {
				n, ok := inv.Hosts.Nodes[name]
				if !ok {
					return errors.New("unknown host")
				}
				role := "worker"
				if n.Role == "server" {
					role = "control-plane"
				}
				fmt.Fprintln(cmd.OutOrStdout(), name, role, n.Address, n.Model, n.Architecture)
				if len(args) > 0 {
					fmt.Fprintln(cmd.OutOrStdout(), "image", n.Image)
				}
			}
			return nil
		}}
	}
	group("get", inspect("nodes", cobra.NoArgs))
	group("describe", inspect("node NAME", cobra.ExactArgs(1)), host.ClusterStatusCommand(load, &s.timeout), describePlatform(s, load, "operator"), describePlatform(s, load, "imageguard"), describePlatform(s, load, "updates"))
	group("prepare", host.MediaCommand(load, &s.timeout))
	group("plan", host.EdgeCommand(load, &s.repoRoot, &s.timeout, false), homelabHost(s, load, false, false), homelabHost(s, load, true, false), newPlanGitOpsCommand(s))
	group("apply", host.EdgeCommand(load, &s.repoRoot, &s.timeout, true), homelabHost(s, load, false, true), homelabHost(s, load, true, true), newApplyGitOpsCommand(s))
	domain.AddCommand(host.KubeconfigCommand(&s.repoRoot, &s.platformFile))
	return domain
}

// Reuse the host operations while exposing only the flags valid for this verb.
func homelabHost(s *commandState, load func() (host.Inventory, error), cluster, apply bool) *cobra.Command {
	legacy := host.Command(&s.repoRoot, &s.platformFile, &s.timeout)
	path := []string{"oem", "diff"}
	if apply {
		path = []string{"bootstrap"}
	}
	if cluster {
		path = []string{"seed-cluster"}
	}
	op, _, err := legacy.Find(path)
	if err != nil {
		panic(err)
	}
	c := &cobra.Command{Use: "node NAME", Short: "Compare managed OEM stages", Args: cobra.ExactArgs(1), RunE: op.RunE}
	if apply {
		c.Short = "Provision the node and converge managed OEM stages"
	}
	c.Flags().AddFlag(legacy.PersistentFlags().Lookup("known-hosts"))
	if !cluster {
		return c
	}
	c.Use = "cluster"
	c.Args = cobra.NoArgs
	c.Short = op.Short
	for _, flag := range []string{"commit", "gitops-repo"} {
		c.Flags().AddFlag(op.Flags().Lookup(flag))
	}
	if apply {
		for _, flag := range []string{"recover-credential", "unusable-version"} {
			if f := op.Flags().Lookup(flag); f != nil {
				c.Flags().AddFlag(f)
			}
		}
	}
	c.RunE = func(cmd *cobra.Command, _ []string) error {
		inv, err := load()
		if err != nil {
			return err
		}
		name, err := inv.ControlPlaneName()
		if err != nil {
			return err
		}
		if apply {
			if err := op.Flags().Set("apply", "true"); err != nil {
				return err
			}
		}
		return op.RunE(cmd, []string{name})
	}
	return c
}
