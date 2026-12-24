package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"github.com/sphr2k/platform/projects/platform/internal/hostupdate"
)

// updateLimit ends an update shortly before systemd would stop its unit.
const updateLimit = 50 * time.Minute

// updateCommands holds the Kairos update commands that run on the host itself.
func updateCommands() *cobra.Command {
	root := &cobra.Command{Use: "platform-agent", SilenceUsage: true}
	root.AddCommand(
		&cobra.Command{
			Use:   "server-update initialize|apply|confirm|request|coordinate|tick [INSTALLED_IMAGE]",
			Short: "Run the local role-specific update journal under a host lock",
			Args:  cobra.RangeArgs(1, 2),
			RunE: func(cmd *cobra.Command, args []string) error {
				if (args[0] == "initialize") != (len(args) == 2) {
					return errors.New("only initialize requires the installed approved image")
				}
				var baseline string
				if len(args) == 2 {
					baseline = args[1]
				}
				ctx, cancel := context.WithTimeout(cmd.Context(), updateLimit)
				defer cancel()
				return hostupdate.ServerUpdate(ctx, args[0], baseline)
			},
		},
		&cobra.Command{
			Use:   "edge-update",
			Short: "Check a release for a host outside the cluster and install it inside its window",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				ctx, cancel := context.WithTimeout(cmd.Context(), updateLimit)
				defer cancel()
				return hostupdate.EdgeUpdate(ctx)
			},
		},
		&cobra.Command{
			Use:   "verify-update IMAGE@sha256:DIGEST",
			Short: "Verify build and deployment evidence without changing the host",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				release, err := hostupdate.Verify(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s approval=%d\n", release.Image, release.Sequence)
				return err
			},
		},
	)
	return root
}
