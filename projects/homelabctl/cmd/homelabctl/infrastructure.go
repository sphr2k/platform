package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/credentials"
	"github.com/sphr2k/platform/projects/homelabctl/internal/infrastructure"
)

func newInfrastructureCommand(state *commandState, apply bool) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "infrastructure",
		Short: "Plan or apply OCI prerequisites through Pulumi",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if apply && !yes {
				return fmt.Errorf("apply infrastructure requires --yes after reviewing plan infrastructure")
			}
			platform, err := config.LoadFile(state.platformFile)
			if err != nil {
				return err
			}
			target, ok := platform.TargetConfig("oke")
			if !ok || target.Infrastructure == nil {
				return fmt.Errorf("targets.oke.infrastructure is required")
			}
			c := *target.Infrastructure
			if err := c.Validate(); err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), state.timeout)
			defer cancel()
			resolver := credentials.DefaultResolver()
			creds, err := resolver.OCI(ctx, c.OCICredentialsSecret)
			if err != nil {
				return err
			}
			stateSource := credentials.CommandSource{Project: c.StateProject, Config: c.StateConfig}
			raw, err := stateSource.Read(ctx, c.StateSecret)
			if err != nil {
				return err
			}
			var backend infrastructure.StateCredentials
			if err := json.Unmarshal([]byte(raw), &backend); err != nil {
				return fmt.Errorf("state credential secret must contain valid JSON")
			}
			temporary, err := infrastructure.MintStateCredentials(ctx, c, backend)
			if err != nil {
				return err
			}
			return infrastructure.Run(ctx, c, creds, temporary, apply, cmd.OutOrStdout())
		}}
	if apply {
		cmd.Flags().BoolVar(&yes, "yes", false, "Apply reviewed infrastructure changes")
	}
	return cmd
}
