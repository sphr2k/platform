package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/sphr2k/platform/projects/platform/internal/agent/guard"
	"github.com/sphr2k/platform/projects/platform/internal/agent/identity"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

// The two kinds of host that ImageGuard supports.
var (
	containerd = identity.Containerd{Socket: "/run/k3s/containerd/containerd.sock"}
	k3s        = guard.Guard{Dir: "/var/lib/rancher/platform-agent", Failure: protocol.LastFailure, Registries: "/etc/platform-agent/registries.yaml", Resolver: containerd}

	storage = identity.Podman{Root: "/var/lib/containers/storage"}
	podman  = guard.Guard{Dir: "/var/lib/platform-agent", Resolver: storage}
)

// inspectIdentity resolves a container on a k3s node. An audit also verifies
// its image, which can contact public registries.
func inspectIdentity(id string, audit bool) error {
	ctx := context.Background()
	var result any
	var err error
	if audit {
		snapshot, e := k3s.Policy()
		if e != nil {
			return e
		}
		result, err = k3s.Audit(ctx, id, snapshot)
	} else {
		result, err = containerd.Resolve(ctx, id)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

// imageguardCommands holds ImageGuard for a Podman host without Kubernetes.
func imageguardCommands() *cobra.Command {
	root := &cobra.Command{Use: "imageguard", Short: "Verify containers on a Podman host", SilenceUsage: true}
	root.AddCommand(
		&cobra.Command{
			Use:   "apply",
			Short: "Replace the active policy with the JSON policy on standard input",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				snapshot, err := podman.Apply(cmd.InOrStdin())
				if err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "policy=%s mode=%s\n", snapshot.Digest, snapshot.Spec.Mode)
				return err
			},
		},
		&cobra.Command{
			Use:   "check-quadlets DIRECTORY",
			Short: "Pull and verify the images of all .container and .image files",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return podman.CheckQuadlets(cmd.Context(), storage, args[0], cmd.ErrOrStderr())
			},
		},
		&cobra.Command{
			Use:   "hook",
			Short: "Verify the container in the OCI state on standard input (createRuntime)",
			Args:  cobra.NoArgs,
			RunE:  func(cmd *cobra.Command, _ []string) error { return podman.Hook(cmd.InOrStdin()) },
		},
	)
	return root
}
