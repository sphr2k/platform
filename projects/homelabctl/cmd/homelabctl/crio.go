package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	charmoutput "github.com/sphr2k/charmcli/output"
	"github.com/sphr2k/platform/projects/homelabctl/internal/bootstrap"
	"github.com/sphr2k/platform/projects/homelabctl/internal/ssh"
	"github.com/sphr2k/platform/projects/homelabctl/internal/worker"
)

func crioNode(
	ctx context.Context, state *commandState, args []string, host string, apply bool, format charmoutput.Format,
) error {
	if len(args) != 1 {
		return fmt.Errorf("--crio-only requires an explicit node name")
	}
	root, err := filepath.Abs(state.repoRoot)
	if err != nil {
		return err
	}
	platform, err := loadPlatform(state.platformFile)
	if err != nil {
		return err
	}
	declared, err := platform.Node(args[0])
	if err != nil {
		targetName, e := bootstrap.NewTargets(root).SingleTarget()
		if e != nil {
			return e
		}
		target, ok := platform.TargetConfig(targetName)
		if !ok || target.OCI == nil || target.OCI.Worker == nil || target.OCI.Worker.Name != args[0] {
			return err
		}
		declared = *target.OCI.Worker
	}
	if host == "" {
		host = declared.Placement.PrimaryIPv4
	}
	if host == "" {
		host = declared.Network.IPv4.Address
	}
	if host == "" {
		return fmt.Errorf("--crio-only requires an independent management address via --host-address")
	}
	runner := worker.Runner{Files: os.DirFS(root), Timeout: state.timeout, SSH: &ssh.Client{
		Port: declared.Auth.Port, User: declared.Auth.Username,
		PublicKey: declared.Auth.SSHPublicKey, IgnoreHostKey: true,
	}}
	changes, err := runner.ReconcileCRIO(ctx, declared, host, apply)
	if err != nil {
		return err
	}
	action := "noop"
	if len(changes) > 0 {
		action = "crio-packages"
	}
	return renderApplyNode(state.runtime.Streams.Out, format, applyNodeOutput{
		Name: declared.Name, Action: action, Fields: changes, DryRun: !apply,
	})
}
