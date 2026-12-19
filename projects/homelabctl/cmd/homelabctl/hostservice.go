package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/sphr2k/charmcli"
	charmoperation "github.com/sphr2k/charmcli/operation"
	charmoutput "github.com/sphr2k/charmcli/output"
	"github.com/sphr2k/platform/projects/homelabctl/internal/bootstrap"
	"github.com/sphr2k/platform/projects/homelabctl/internal/hostrecovery"
	"github.com/sphr2k/platform/projects/homelabctl/internal/ssh"
	"github.com/sphr2k/platform/projects/homelabctl/internal/worker"
)

type hostServiceOutput struct {
	Plan    hostrecovery.Plan `json:"plan" yaml:"plan"`
	Effects []string          `json:"effects" yaml:"effects"`
	Result  string            `json:"result,omitempty" yaml:"result,omitempty"`
}

func newHostServiceCommand(state *commandState, apply bool) *cobra.Command {
	var product, action, nodeUID, address string
	var yes bool
	selector := charmoutput.NewSelector(charmoutput.Human, charmoutput.Human, charmoutput.JSON, charmoutput.YAML)
	command := &cobra.Command{Use: "host-service NAME", Short: "Plan explicit independent host-service recovery or removal", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if nodeUID == "" || product == "" || action == "" || address == "" {
			return charmcli.Usage(fmt.Errorf("host-service requires --product, --action, --node-uid and --host-address"))
		}
		format, err := selector.Format()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), state.timeout)
		defer cancel()
		platform, err := loadPlatform(state.platformFile)
		if err != nil {
			return err
		}
		root, err := filepath.Abs(state.repoRoot)
		if err != nil {
			return err
		}
		targetName, err := bootstrap.NewTargets(root).SingleTarget()
		if err != nil {
			return err
		}
		target, ok := platform.TargetConfig(targetName)
		if !ok {
			return fmt.Errorf("target %s is undeclared", targetName)
		}
		service, ok := target.HostServices[product]
		if !ok {
			return fmt.Errorf("target %s has no reviewed %s recovery artifacts", targetName, product)
		}
		node, err := platform.Node(args[0])
		if err != nil {
			if target.OCI == nil || target.OCI.Worker == nil || target.OCI.Worker.Name != args[0] {
				return err
			}
			node = *target.OCI.Worker
		}
		cluster := ""
		if target.Fabrik != nil {
			cluster = target.Fabrik.ClusterID
		}
		if hostrecovery.Product(product) == hostrecovery.ImageGuard && target.ImageGuard != nil {
			cluster = target.ImageGuard.ClusterID
		}
		if cluster == "" {
			return fmt.Errorf("target has no declared cluster identity")
		}
		var seed []byte
		if hostrecovery.Product(product) == hostrecovery.ImageGuard && hostrecovery.Action(action) == hostrecovery.Recover {
			if target.ImageGuard == nil {
				return fmt.Errorf("ImageGuard policy seed is undeclared")
			}
			seed, err = fs.ReadFile(os.DirFS(root), target.ImageGuard.PolicySeed)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(seed)
			if hex.EncodeToString(sum[:]) != target.ImageGuard.PolicySHA256 {
				return fmt.Errorf("ImageGuard source policy seed hash mismatch")
			}
		}
		runner := worker.Runner{Timeout: state.timeout, SSH: &ssh.Client{Port: node.Auth.Port, User: node.Auth.Username, PublicKey: node.Auth.SSHPublicKey}}
		instance, err := runner.InspectHostService(ctx, node, address)
		if err != nil {
			return err
		}
		artifact, err := service.RecoveryArtifact(hostrecovery.Product(product), instance.Platform)
		if err != nil {
			return err
		}
		plan := hostrecovery.Plan{Node: node.Name, NodeUID: nodeUID, ClusterID: cluster, BootID: instance.BootID, Product: hostrecovery.Product(product), Action: hostrecovery.Action(action), Artifact: artifact}
		var fabrikAccess *fabrikRecoveryAccess
		if plan.Product == hostrecovery.Fabrik {
			fabrikAccess, err = prepareFabrikRecovery(ctx, state.kubeconfig, plan)
			if err != nil {
				return err
			}
			plan.FabrikOperation = fabrikAccess.operation
		}
		effects, err := plan.Effects()
		if err != nil {
			return err
		}
		cache, err := os.UserCacheDir()
		if err != nil {
			return err
		}
		resolver := hostrecovery.Resolver{CacheDir: filepath.Join(cache, "homelabctl", "host-service")}
		if _, err = resolver.Resolve(ctx, artifact); err != nil {
			return err
		}
		output := hostServiceOutput{Plan: plan, Effects: effects}
		if !apply {
			return writeHostServiceOutput(state.runtime.Streams.Out, format, output)
		}
		if err = writeHostServiceOutput(state.runtime.Streams.Err, charmoutput.Human, output); err != nil {
			return err
		}
		changes := make([]charmoperation.Change, 0, len(effects))
		for _, effect := range effects {
			changes = append(changes, charmoperation.Change{Resource: product + "/" + node.Name, Action: action, Details: []string{effect}})
		}
		confirmed, err := charmoperation.ConfirmApply(ctx, state.runtime, charmoperation.Plan{Summary: product + " " + action + " on " + node.Name, Changes: changes}, charmoperation.ConfirmOptions{Title: "Apply host-service operation?", Description: "Execute the canonical installer through independent Rig transport.", Bypass: yes})
		if err != nil {
			return err
		}
		if !confirmed {
			return charmcli.Exit(1)
		}
		inputs := worker.HostServiceInputs{PolicySeed: seed}
		if fabrikAccess != nil {
			inputs.FabrikCredentials, err = fabrikAccess.credentials(ctx)
			if err != nil {
				return err
			}
		}
		output.Result, err = runner.ApplyHostService(ctx, node, address, plan, resolver, inputs)
		if err != nil {
			return err
		}
		return writeHostServiceOutput(state.runtime.Streams.Out, format, output)
	}}
	command.Flags().StringVar(&product, "product", "", "Host service: imageguard, fabrik or mediastorage")
	command.Flags().StringVar(&action, "action", "", "Explicit action: recover or remove")
	command.Flags().StringVar(&nodeUID, "node-uid", "", "Reviewed Kubernetes node UID; no API lookup is required")
	command.Flags().StringVar(&address, "host-address", "", "Independent management address")
	if apply {
		command.Short = "Apply explicit independent host-service recovery or removal"
		command.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm the displayed operation without a terminal prompt")
	}
	selector.AddFlags(command)
	return command
}

func writeHostServiceOutput(w io.Writer, format charmoutput.Format, value hostServiceOutput) error {
	return charmoutput.Write(w, format, value, charmoutput.Renderers[hostServiceOutput]{Human: func(w io.Writer, value hostServiceOutput) error {
		_, err := fmt.Fprintf(w, "%s %s on %s (boot %s)\nInstaller: %s\nDelivery: %s\nExecutable: %s %s\n\n%s\n%s", value.Plan.Product, value.Plan.Action, value.Plan.Node, value.Plan.BootID, value.Plan.Artifact.TargetReference, value.Plan.Artifact.Reference, value.Plan.Artifact.Platform, value.Plan.Artifact.ExpectedSHA256, strings.Join(value.Effects, "\n"), value.Result)
		return err
	}})
}
