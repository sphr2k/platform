package host

import (
	"context"
	"errors"
	"fmt"
	"github.com/spf13/cobra"
	"github.com/sphr2k/platform/projects/platform/internal/hostupdate"
	"github.com/sphr2k/platform/projects/platform/internal/secretref"
	"os"
	"path/filepath"
	"time"
)

func Command(root, config *string, timeout *time.Duration) *cobra.Command {
	var known, source, user, commit, checkout string
	var activate bool
	var recovery credentialRecovery
	var toolsDir, slotSHA, receipt string
	h := &cobra.Command{Use: "host", Short: "Manage Kairos bootstrap and OEM configuration"}
	h.PersistentFlags().StringVar(&known, "known-hosts", "", "Verified OpenSSH host key file (defaults to ~/.ssh/known_hosts)")
	oem := &cobra.Command{Use: "oem", Short: "Compare or activate managed boot stages"}
	h.AddCommand(oem, placementCommand(root, config, timeout))
	h.AddCommand(&cobra.Command{Use: "edge-update scheduled|handoff", Short: "Check a standalone edge release or transfer timer ownership", ValidArgs: []string{"scheduled", "handoff"}, Args: cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs), RunE: func(cmd *cobra.Command, args []string) error {
		ctx, cancel := context.WithTimeout(cmd.Context(), *timeout)
		defer cancel()
		return hostupdate.EdgeUpdate(ctx, args[0])
	}})
	h.AddCommand(&cobra.Command{Use: "server-update initialize|apply|confirm|request|coordinate|tick [INSTALLED_IMAGE]", Short: "Run the local role-specific update journal under a host lock", Args: cobra.RangeArgs(1, 2), RunE: func(cmd *cobra.Command, args []string) error {
		var baseline string
		if (args[0] == "initialize") != (len(args) == 2) {
			return errors.New("only initialize requires the installed approved image")
		}
		if len(args) == 2 {
			baseline = args[1]
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), *timeout)
		defer cancel()
		return hostupdate.ServerUpdate(ctx, args[0], baseline)
	}})
	h.AddCommand(&cobra.Command{Use: "discover-update MODEL", Short: "Find the highest verified approval among recent generic or rpi4 builds", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		ctx, cancel := context.WithTimeout(cmd.Context(), *timeout)
		defer cancel()
		release, err := hostupdate.Discover(ctx, args[0])
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s approval=%d\n", release.Image, release.Sequence)
		return err
	}})
	h.AddCommand(&cobra.Command{Use: "verify-update IMAGE@sha256:DIGEST", Short: "Verify build and deployment evidence without changing a host", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		release, err := hostupdate.Verify(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s approval=%d\n", release.Image, release.Sequence)
		return err
	}})
	for _, op := range []string{"validate", "seed", "bootstrap", "seed-cluster", "record-restore", "bootstrap-updater", "migration-audit", "diff", "apply"} {
		parent := h
		if op == "diff" || op == "apply" {
			parent = oem
		}
		c := &cobra.Command{Use: op + " HOST", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			path := *config
			if !filepath.IsAbs(path) {
				path = filepath.Join(*root, path)
			}
			i, err := Load(path)
			if err != nil {
				return err
			}
			id := args[0]
			n, ok := i.Hosts.Nodes[id]
			if !ok {
				return errors.New("unknown host")
			}
			desired, err := i.files(*root, id)
			if err != nil {
				return err
			}
			if op == "validate" {
				return nil
			}
			if op == "seed" {
				data, err := i.seed(id)
				if err != nil {
					return err
				}
				_, err = cmd.OutOrStdout().Write(data)
				return err
			}
			if known == "" {
				home, err := os.UserHomeDir()
				if err != nil {
					return err
				}
				known = filepath.Join(home, ".ssh", "known_hosts")
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), *timeout)
			defer cancel()
			settings := i.Hosts.Defaults.SSH
			if op == "migration-audit" {
				n, settings, err = migrationSource(n, source, user, settings)
				if err != nil {
					return err
				}
			}
			if op == "bootstrap-updater" {
				run, err := connectWithTimeout(ctx, n, settings, known, 6*time.Minute)
				if err != nil {
					return err
				}
				return bootstrapUpdater(run, id, n, toolsDir, slotSHA)
			}
			run, err := connect(ctx, n, settings, known)
			if err != nil {
				return err
			}
			if op == "record-restore" {
				data, err := os.ReadFile(receipt)
				if err != nil {
					return err
				}
				return recordRestore(run, id, n, data, time.Now())
			}
			if op == "seed-cluster" {
				return i.seedCluster(ctx, id, n, checkout, commit, activate, recovery, run, secretref.Doppler, cmd.OutOrStdout())
			}
			if op == "migration-audit" {
				return auditMigration(run, cmd.OutOrStdout())
			}
			return i.reconcile(ctx, id, op, desired, run, secretref.Doppler, cmd.OutOrStdout())
		}}
		if op == "migration-audit" {
			c.Short = "Inspect an existing Incus source without changing it"
			c.Flags().StringVar(&source, "source-address", "", "Existing private IPv4 address")
			c.Flags().StringVar(&user, "source-user", "", "Existing SSH user")
		}
		if op == "seed-cluster" {
			c.Short = "Check the published k3s seeds or install them once before Argo takes ownership"
			c.Flags().StringVar(&commit, "commit", "", "Reviewed GitOps branch HEAD (full SHA)")
			c.Flags().StringVar(&checkout, "gitops-repo", os.Getenv("GITOPS_REPO"), "Local GitOps repository")
			c.Flags().StringVar(&recovery.target, "recover-credential", "", "Recover only a missing doppler or repository credential after handoff")
			c.Flags().StringVar(&recovery.version, "unusable-version", "", "Confirm the resourceVersion of an unusable credential for repair")
			c.Flags().BoolVar(&activate, "apply", false, "Install the initial seeds on an unmanaged server")
		}
		if op == "bootstrap-updater" {
			c.Short = "Initialize an approved node baseline using transient, pinned tools"
			c.Flags().StringVar(&toolsDir, "tools-dir", "", "Directory containing verified Linux tools for the target architecture")
			c.Flags().StringVar(&slotSHA, "slot-sha256", "", "Independent SHA256 of the installed active slot")
		}
		if op == "record-restore" {
			c.Short = "Record an operator-verified restore and arm the next Pi maintenance window"
			c.Flags().StringVar(&receipt, "receipt", "", "Restore evidence JSON for the exact transition")
		}
		parent.AddCommand(c)
	}
	return h
}
