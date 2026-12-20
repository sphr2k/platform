// Package homelab is the resource-oriented operator CLI for homelab state.
package homelab

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"charm.land/fang/v2"
	"github.com/spf13/cobra"
	"github.com/sphr2k/charmcli"
	charmoperation "github.com/sphr2k/charmcli/operation"
	charmoutput "github.com/sphr2k/charmcli/output"
	charmrender "github.com/sphr2k/charmcli/render"
	charmui "github.com/sphr2k/charmcli/ui"
	"github.com/sphr2k/platform/projects/platform/internal/app"
	"github.com/sphr2k/platform/projects/platform/internal/bootstrap"
	"github.com/sphr2k/platform/projects/platform/internal/cli"
	"github.com/sphr2k/platform/projects/platform/internal/cluster"
	"github.com/sphr2k/platform/projects/platform/internal/config"
	"github.com/sphr2k/platform/projects/platform/internal/gitops"
	"github.com/sphr2k/platform/projects/platform/internal/host"
	"github.com/sphr2k/platform/projects/platform/internal/kube"
	"github.com/sphr2k/platform/projects/platform/internal/node"
	"github.com/sphr2k/platform/projects/platform/internal/redact"
	"github.com/sphr2k/platform/projects/platform/internal/status"
	updates "github.com/sphr2k/platform/projects/platform/internal/update"
	"golang.org/x/term"
)

var compose app.Factory = app.Compose

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

type commandState struct {
	runtime        *charmcli.Runtime
	kubeconfig     string
	platformFile   string
	repoRoot       string
	timeout        time.Duration
	nonInteractive bool
}

// Main runs the CLI with release metadata from the executable.
func Main(v, revision, built string) int {
	version, commit, date = v, revision, built
	return run(context.Background(), os.Args[1:], os.Stdout, os.Stderr)
}

func run(parent context.Context, args []string, stdout, stderr io.Writer) int {
	if args == nil {
		args = []string{}
	}
	redactor := redact.New()
	application := charmcli.New(
		charmcli.WithBuildInfo(charmcli.BuildInfo{Version: version, Commit: commit, Date: date}),
		charmcli.WithFangOptions(fang.WithErrorHandler(func(w io.Writer, _ fang.Styles, err error) {
			_, _ = fmt.Fprintln(w, err.Error())
		})),
		charmcli.WithErrorTransform(func(err error) error {
			if err == nil {
				return nil
			}
			if strings.Contains(err.Error(), "imageguard-only") {
				return errors.New("--imageguard-only was retired; use homelabctl plan/apply host-service NAME --product=imageguard --action=recover")
			}
			return errors.New(redactor.String(err.Error()))
		}),
	)
	streams := charmcli.Streams{In: os.Stdin, Out: stdout, Err: stderr}
	return application.Run(parent, args, streams, newRootCommand)
}

func newRootCommand(runtime *charmcli.Runtime) *cobra.Command {
	file, ok := runtime.Streams.Out.(interface{ Fd() uintptr })
	if !ok || !term.IsTerminal(int(file.Fd())) {
		runtime.Capabilities.Interactive = false
	}
	state := &commandState{
		runtime:      runtime,
		platformFile: "platform.yaml",
		repoRoot:     ".",
		timeout:      10 * time.Minute,
	}
	root := &cobra.Command{
		Use:   "homelabctl",
		Short: "Inspect and converge homelab infrastructure",
		Long:  "Inspect and converge the declared homelab cluster and nodes using one resource-oriented command language.",
		Example: strings.Join([]string{
			"homelabctl get nodes",
			"homelabctl describe node worker-01",
			"homelabctl apply node worker-01",
			"homelabctl apply cluster",
			"homelabctl doctor",
		}, "\n"),
	}
	root.PersistentFlags().StringVar(&state.kubeconfig, "kubeconfig", "", "Kubeconfig for the target cluster (default: ambient current context)")
	root.PersistentFlags().StringVar(&state.platformFile, "platform-file", "platform.yaml", "Platform configuration")
	root.PersistentFlags().StringVar(&state.repoRoot, "repo-root", ".", "Repository root")
	root.PersistentFlags().DurationVar(&state.timeout, "timeout", 10*time.Minute, "Overall command timeout")
	root.PersistentFlags().BoolVar(&state.nonInteractive, "non-interactive", false, "Disable interactive prompts and terminal UI")
	root.PersistentPreRunE = func(_ *cobra.Command, _ []string) error {
		if state.timeout <= 0 {
			return charmcli.Usage(errors.New("--timeout must be positive"))
		}
		if state.nonInteractive {
			state.runtime.Capabilities.Interactive = false
		}
		return nil
	}

	root.AddCommand(newGetCommand(state), newDescribeCommand(state), newApplyCommand(state), newDoctorCommand(state), newGitOpsCommand(state), newUpdateCommand(state), newSecretsCommand(state), newCodexCommand(state), newAuthCommand(state))
	root.AddCommand(host.KubeconfigCommand(&state.repoRoot, &state.platformFile), newObserveCommand(state), host.Command(&state.repoRoot, &state.platformFile, &state.timeout))
	configureUnifiedCommands(root, state)
	root.AddCommand(newHomelabCommand(state))
	if filepath.Base(os.Args[0]) == "platformctl" {
		root.Use = "platformctl"
	}
	return root
}

func newGitOpsCommand(state *commandState) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gitops",
		Short: "Inspect, plan, and apply GitOps changes",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			renderer := charmrender.New(state.runtime.Streams.Out)
			charmui.PrintOperationPlan(state.runtime.Streams.Out, renderer, charmui.OperationPlan{
				Title: "GitOps status",
				Context: []charmui.Field{
					{Label: "source revision", Value: gitValue(state.repoRoot, "rev-parse", "--short", "HEAD")},
					{Label: "GitOps checkout", Value: gitopsCheckout(state.repoRoot)},
					{Label: "next", Value: "homelabctl gitops plan"},
				},
			})
			return nil
		},
	}
	var details bool
	plan := &cobra.Command{
		Use:   "plan",
		Short: "Render and preview validated GitOps changes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			renderer := charmrender.New(state.runtime.Streams.Out)
			charmui.PrintHeader(state.runtime.Streams.Out, renderer, charmui.Header{
				Title: "GitOps plan", Context: []charmui.Field{{Label: "workspace", Value: state.repoRoot}},
			})
			operation, err := nativeGitOps(state, state.runtime.Streams.Out, renderer)
			if err != nil {
				return err
			}
			result, err := operation.Plan(cmd.Context())
			printRenderSummary(state.runtime.Streams.Out, renderer, result.Render, details)
			printChangeSet(state.runtime.Streams.Out, renderer, result.ChangeSet)
			if err != nil {
				charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: false, Message: err.Error()})
				return err
			}
			charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: true, Message: "validated render plan"})
			return nil
		},
	}
	plan.Flags().BoolVar(&details, "details", false, "Show rendered component phases")
	cmd.AddCommand(plan)
	var yes, refresh bool
	apply := &cobra.Command{
		Use:   "apply",
		Short: "Render once, then commit and push the confirmed GitOps change",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			renderer := charmrender.New(state.runtime.Streams.Out)
			charmui.PrintHeader(state.runtime.Streams.Out, renderer, charmui.Header{Title: "GitOps apply", Context: []charmui.Field{{Label: "workspace", Value: state.repoRoot}}})
			operation, err := nativeGitOps(state, state.runtime.Streams.Out, renderer)
			if err != nil {
				return err
			}
			prepared, err := operation.Prepare(cmd.Context())
			if err != nil {
				charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: false, Message: err.Error()})
				return err
			}
			defer prepared.Close()
			printRenderSummary(state.runtime.Streams.Out, renderer, prepared.Render, details)
			printChangeSet(state.runtime.Streams.Out, renderer, prepared.ChangeSet)
			if prepared.ChangeSet.Added+prepared.ChangeSet.Modified+prepared.ChangeSet.Deleted == 0 {
				charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: true, Message: "no GitOps change to apply"})
				return nil
			}
			confirmed, err := charmui.Confirm(cmd.Context(), state.runtime, charmui.ConfirmOptions{
				Title:       "Apply GitOps change?",
				Description: "This commits and pushes the rendered GitOps checkout.",
				Bypass:      yes,
			})
			if err != nil {
				return err
			}
			if !confirmed {
				return charmcli.Exit(1)
			}
			result, err := operation.Publish(cmd.Context(), prepared)
			printChangeSet(state.runtime.Streams.Out, renderer, result.ChangeSet)
			if err != nil {
				charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: false, Message: err.Error()})
				return err
			}
			var argo argoRefresh
			if refresh {
				argo, err = prepareArgoRefresh(state.kubeconfig, result.Render, result.ChangeSet)
				if err != nil {
					publishErr := fmt.Errorf("GitOps change was published, but Argo refresh could not be prepared: %w", err)
					charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: false, Message: publishErr.Error()})
					return publishErr
				}
				if err := argo.run(cmd.Context()); err != nil {
					publishErr := fmt.Errorf("GitOps change was published, but Argo refresh failed: %w", err)
					charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: false, Message: publishErr.Error()})
					return publishErr
				}
			}
			checkout := gitopsCheckout(state.repoRoot)
			message := "GitOps change applied"
			fields := []charmui.Field{
				{Label: "commit", Value: gitValue(checkout, "rev-parse", "--short", "HEAD")},
				{Label: "branch", Value: gitValue(checkout, "branch", "--show-current")},
			}
			if refresh {
				message = "GitOps change applied and Argo refresh requested"
				fields = append(fields,
					charmui.Field{Label: "application refresh requested", Value: refreshTargetNames(argo.targets.Applications)},
					charmui.Field{Label: "ApplicationSet refresh requested", Value: refreshTargetNames(argo.targets.ApplicationSets)},
				)
			}
			charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{
				OK: true, Message: message, Fields: fields,
			})
			return nil
		},
	}
	apply.Flags().BoolVar(&yes, "yes", false, "Confirm without a terminal prompt")
	apply.Flags().BoolVar(&refresh, "refresh", false, "Refresh affected Argo Applications and ApplicationSets")
	apply.Flags().BoolVar(&details, "details", false, "Show rendered component phases")
	cmd.AddCommand(apply)
	return cmd
}

func nativeGitOps(state *commandState, writer io.Writer, renderer charmrender.Renderer) (gitops.Operation, error) {
	root, err := filepath.Abs(state.repoRoot)
	if err != nil {
		return gitops.Operation{}, fmt.Errorf("resolve repository root: %w", err)
	}
	state.repoRoot = root
	platform, err := loadPlatform(state.platformFile)
	if err != nil {
		return gitops.Operation{}, err
	}
	targetName, err := bootstrap.NewTargets(state.repoRoot).SingleTarget()
	if err != nil {
		return gitops.Operation{}, err
	}
	target, ok := platform.TargetConfig(targetName)
	if !ok {
		return gitops.Operation{}, fmt.Errorf("platform config has no %q target", targetName)
	}
	if target.Gitops.Repository == "" || target.KubernetesVersion == "" {
		return gitops.Operation{}, fmt.Errorf("target %q must define gitops.repository and kubernetesVersion", targetName)
	}
	lastSection := ""
	return gitops.Operation{
		RepoRoot:          state.repoRoot,
		GitOpsCheckout:    gitopsCheckout(state.repoRoot),
		SyncLocalCheckout: localGitOpsSyncEnabled(),
		BaselineReporter: func(b gitops.CheckoutBaseline) {
			result := "unchanged"
			if b.Updated {
				result = "fast-forwarded"
			}
			fmt.Fprintf(writer, "GitOps baseline\n  checkout  %s\n  before    %.12s\n  origin    %.12s\n  active    %.12s\n  status    %s\n", b.Checkout, b.Before, b.Remote, b.After, result)
		},
		Target:     targetName,
		GitOpsRepo: target.Gitops.Repository, GitOpsRevision: target.Gitops.Revision,
		KubernetesVersion: target.KubernetesVersion,
		Renderer: gitops.Renderer{RepoRoot: state.repoRoot, Reporter: func(event gitops.RenderEvent) {
			if event.Section != lastSection {
				charmui.PrintSection(writer, renderer, charmui.Section{Title: event.Section})
				lastSection = event.Section
			}
			charmui.PrintStatusLine(writer, renderer, charmui.StatusLine{Level: renderEventLevel(event.Level), Label: event.Label, Value: event.Value})
		}},
	}, nil
}

func printChangeSet(writer io.Writer, renderer charmrender.Renderer, changeSet gitops.ChangeSet) {
	paths := changeSet.Paths[:min(len(changeSet.Paths), 20)]
	charmui.PrintChangeSet(writer, renderer, charmui.ChangeSet{Added: changeSet.Added, Modified: changeSet.Modified, Deleted: changeSet.Deleted, Paths: paths, Omitted: len(changeSet.Paths) - len(paths)})
	if changeSet.WarningRisk != "" || changeSet.BlockingRisk != "" {
		charmui.PrintRisks(writer, renderer, []charmui.Risk{{Level: riskLevel(changeSet), Message: firstNonEmpty(changeSet.BlockingRisk, changeSet.WarningRisk)}})
	}
}

func printRenderSummary(writer io.Writer, renderer charmrender.Renderer, result gitops.RenderResult, details bool) {
	if len(result.Components) == 0 {
		return
	}
	groupsByWave := map[string][]charmui.DetailRow{}
	for _, component := range result.Components {
		wave := componentWave(component)
		name := component.Scope + "/" + component.Name
		if component.SplitPhase != "" {
			name += "/" + component.SplitPhase
		}
		row := charmui.DetailRow{Level: charmui.EventSuccess, Label: name, Value: component.Namespace}
		if details && len(component.Phases) > 0 {
			row.Details = []string{componentPhaseSummary(component.Phases)}
		}
		groupsByWave[wave] = append(groupsByWave[wave], row)
	}
	waves := make([]string, 0, len(groupsByWave))
	for wave := range groupsByWave {
		waves = append(waves, wave)
	}
	sortWaves(waves)
	groups := make([]charmui.DetailGroup, 0, len(waves))
	for _, wave := range waves {
		groups = append(groups, charmui.DetailGroup{Title: "Wave " + wave, Rows: groupsByWave[wave]})
	}
	charmui.PrintGroupedDetails(writer, renderer, charmui.GroupedDetails{Title: "Applications by wave", Groups: groups})
}

func sortWaves(waves []string) {
	sort.Slice(waves, func(i, j int) bool {
		left, leftIsNumeric := waveNumber(waves[i])
		right, rightIsNumeric := waveNumber(waves[j])
		switch {
		case leftIsNumeric && rightIsNumeric:
			return left < right
		case leftIsNumeric:
			return true
		case rightIsNumeric:
			return false
		default:
			return waves[i] < waves[j]
		}
	})
}

func waveNumber(wave string) (int, bool) {
	value, err := strconv.Atoi(wave)
	return value, err == nil
}

func componentPhaseSummary(phases []string) string {
	labels := make([]string, 0, len(phases))
	for _, phase := range phases {
		if len(phase) >= 3 && phase[2] == '-' {
			phase = phase[3:]
		}
		if phase == "namespace" {
			phase = "ns"
		}
		labels = append(labels, phase)
	}
	return strings.Join(labels, " · ")
}

func componentWave(component gitops.Component) string {
	if len(component.Name) < 3 || component.Name[2] != '-' {
		return "—"
	}
	if component.Scope == "apps" {
		return component.Name[:2] + "0"
	}
	return component.Name[:2]
}

func renderEventLevel(level string) charmui.EventLevel {
	return engineEventLevel(level)
}

func riskLevel(changeSet gitops.ChangeSet) charmui.RiskLevel {
	if changeSet.BlockingRisk != "" {
		return charmui.RiskBlocking
	}
	return charmui.RiskWarning
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func gitValue(directory string, args ...string) string {
	command := exec.Command("git", append([]string{"-C", directory}, args...)...)
	output, err := command.Output()
	if err != nil {
		return "unavailable"
	}
	return strings.TrimSpace(string(output))
}

func gitopsCheckout(repoRoot string) string {
	checkout := os.Getenv("GITOPS_REPO")
	if checkout == "" {
		checkout = filepath.Join(repoRoot, "..", "homelab-gitops")
	}
	return checkout
}

func engineEventLevel(level string) charmui.EventLevel {
	switch level {
	case "success":
		return charmui.EventSuccess
	case "warning":
		return charmui.EventWarning
	case "error":
		return charmui.EventError
	default:
		return charmui.EventInfo
	}
}

func newUpdateCommand(state *commandState) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Inspect, plan, and apply repository dependency updates",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			renderer := charmrender.New(state.runtime.Streams.Out)
			markers, markerErr := updates.DiscoverMarkers(state.repoRoot)
			bundle, bundleErr := updates.PlatformBundleRef(filepath.Join(state.repoRoot, "vendir.lock.yml"))
			if markerErr != nil {
				return markerErr
			}
			if bundleErr != nil {
				return bundleErr
			}
			charmui.PrintOperationPlan(state.runtime.Streams.Out, renderer, charmui.OperationPlan{
				Title: "Update status",
				Context: []charmui.Field{
					{Label: "dependency markers", Value: fmt.Sprintf("%d", len(markers))},
					{Label: "platform bundle", Value: bundle},
					{Label: "next", Value: "homelabctl update apps"},
				},
			})
			return nil
		},
	}
	cmd.AddCommand(newUpdateAppsCommand(state), newPlatformComponentsCommand(state))
	return cmd
}

func newSecretsCommand(state *commandState) *cobra.Command {
	cmd := &cobra.Command{Use: "secrets", Short: "Manage operator secrets"}
	cmd.AddCommand(&cobra.Command{
		Use:   "smb [ARGS...]",
		Short: "Manage Doppler SMB credentials",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPythonModule(cmd, state, "homelab_tools.smb", args...)
		},
	})
	return cmd
}

func newCodexCommand(state *commandState) *cobra.Command {
	return &cobra.Command{
		Use:   "codex [ARGS...]",
		Short: "Manage the Codex workstation",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPythonModule(cmd, state, "homelab_tools.codex", args...)
		},
	}
}

func runPythonModule(cmd *cobra.Command, state *commandState, module string, args ...string) error {
	arguments := append([]string{"run", "python", "-m", module}, args...)
	command := exec.CommandContext(cmd.Context(), "uv", arguments...)
	command.Dir = state.repoRoot
	command.Stdin = state.runtime.Streams.In
	command.Stdout = state.runtime.Streams.Out
	command.Stderr = state.runtime.Streams.Err
	if err := command.Run(); err != nil {
		return fmt.Errorf("%s: %w", module, err)
	}
	return nil
}

func newUpdateAppsCommand(state *commandState) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "apps",
		Short: "Plan application dependency updates",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			renderer := charmrender.New(state.runtime.Streams.Out)
			charmui.PrintHeader(state.runtime.Streams.Out, renderer, charmui.Header{Title: "Update applications", Context: []charmui.Field{{Label: "workspace", Value: state.repoRoot}}})
			operation := updates.AppsOperation{RepoRoot: state.repoRoot, Timeout: state.timeout}
			plan, err := operation.Plan(cmd.Context(), updateProgress(state.runtime.Streams.Out, renderer))
			if err != nil {
				charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: false, Message: err.Error()})
				return err
			}
			printAppsPlan(state.runtime.Streams.Out, renderer, plan)
			charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: true, Message: "application update plan completed"})
			return nil
		},
	}
	var yes bool
	apply := &cobra.Command{
		Use:   "apply",
		Short: "Apply planned application dependency updates",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			renderer := charmrender.New(state.runtime.Streams.Out)
			charmui.PrintHeader(state.runtime.Streams.Out, renderer, charmui.Header{Title: "Apply application updates", Context: []charmui.Field{{Label: "workspace", Value: state.repoRoot}}})
			operation := updates.AppsOperation{RepoRoot: state.repoRoot, Timeout: state.timeout}
			plan, err := operation.Plan(cmd.Context(), updateProgress(state.runtime.Streams.Out, renderer))
			if err != nil {
				charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: false, Message: err.Error()})
				return err
			}
			printAppsPlan(state.runtime.Streams.Out, renderer, plan)
			if len(plan.Changes) == 0 {
				charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: true, Message: "all application dependencies are current"})
				return nil
			}
			confirmed, err := charmui.Confirm(cmd.Context(), state.runtime, charmui.ConfirmOptions{
				Title:       "Apply application updates?",
				Description: "This patches tracked dependency markers and synchronizes updated vendir sources.",
				Bypass:      yes,
			})
			if err != nil {
				return err
			}
			if !confirmed {
				return charmcli.Exit(1)
			}
			result, err := operation.Apply(cmd.Context(), plan)
			if err != nil {
				charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: false, Message: err.Error()})
				return err
			}
			fields := []charmui.Field{
				{Label: "targets", Value: fmt.Sprintf("%d", result.Targets)}, {Label: "files", Value: fmt.Sprintf("%d", result.Files)},
			}
			if len(result.SyncedPaths) > 0 {
				fields = append(fields, charmui.Field{Label: "synced", Value: strings.Join(result.SyncedPaths, ", ")})
			}
			charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: true, Message: "application updates applied", Fields: fields})
			return nil
		},
	}
	apply.Flags().BoolVar(&yes, "yes", false, "Confirm without a terminal prompt")
	cmd.AddCommand(apply)
	return cmd
}

func newPlatformComponentsCommand(state *commandState) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "platform-components",
		Short: "Plan platform component updates",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			renderer := charmrender.New(state.runtime.Streams.Out)
			charmui.PrintHeader(state.runtime.Streams.Out, renderer, charmui.Header{Title: "Update platform components", Context: []charmui.Field{{Label: "workspace", Value: state.repoRoot}}})
			plan, err := (updates.PlatformOperation{RepoRoot: state.repoRoot}).Plan()
			if err != nil {
				return err
			}
			printPlatformPlan(state.runtime.Streams.Out, renderer, plan)
			charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: true, Message: "platform component plan completed"})
			return nil
		},
	}
	var yes bool
	apply := &cobra.Command{
		Use:   "apply",
		Short: "Synchronize platform component updates",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			renderer := charmrender.New(state.runtime.Streams.Out)
			charmui.PrintHeader(state.runtime.Streams.Out, renderer, charmui.Header{Title: "Apply platform components", Context: []charmui.Field{{Label: "workspace", Value: state.repoRoot}}})
			operation := updates.PlatformOperation{RepoRoot: state.repoRoot}
			prepared, err := operation.Prepare(cmd.Context(), platformProgress(state))
			if err != nil {
				return err
			}
			defer prepared.Close()
			printPlatformPlan(state.runtime.Streams.Out, renderer, prepared.Plan)
			if prepared.Plan.Empty() {
				charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: true, Message: "platform components already current"})
				return nil
			}
			confirmed, err := charmui.Confirm(cmd.Context(), state.runtime, charmui.ConfirmOptions{
				Title:       "Apply platform component update?",
				Description: "This synchronizes vendir-managed platform component files.",
				Bypass:      yes,
			})
			if err != nil {
				return err
			}
			if !confirmed {
				return charmcli.Exit(1)
			}
			result, err := operation.ApplyPrepared(cmd.Context(), prepared, platformProgress(state))
			if err != nil {
				charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: false, Message: err.Error()})
				return err
			}
			message := "platform components already current"
			if len(result.Paths) > 0 {
				message = "platform components synchronized"
			}
			charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: true, Message: message, Fields: []charmui.Field{{Label: "bundle", Value: result.Before + " → " + result.After}}})
			return nil
		},
	}
	apply.Flags().BoolVar(&yes, "yes", false, "Confirm without a terminal prompt")
	cmd.AddCommand(apply)
	return cmd
}

func updateProgress(writer io.Writer, renderer charmrender.Renderer) updates.Progress {
	stream := charmui.EventStream{Writer: writer, Renderer: renderer}
	return func(message string) {
		stream.Event(charmui.Event{Level: charmui.EventInfo, Message: message})
	}
}

func printPlatformPlan(writer io.Writer, renderer charmrender.Renderer, plan updates.PlatformPlan) {
	charmoperation.PrintPlan(writer, renderer, platformOperationPlan(plan), charmoperation.RenderOptions{Title: "Platform component plan"})
	for _, consumer := range plan.Consumers {
		charmui.PrintStatusLine(writer, renderer, charmui.StatusLine{Level: charmui.EventInfo, Label: consumer.Path, Value: consumer.Current + " → " + consumer.Next})
	}
}

func printAppsPlan(writer io.Writer, renderer charmrender.Renderer, plan updates.AppsPlan) {
	charmui.PrintSection(writer, renderer, charmui.Section{Title: "Plan"})
	charmui.PrintStatusLine(writer, renderer, charmui.StatusLine{Level: charmui.EventSuccess, Label: "sources", Value: fmt.Sprintf("%d", plan.Sources)})
	charmui.PrintStatusLine(writer, renderer, charmui.StatusLine{Level: charmui.EventSuccess, Label: "targets", Value: fmt.Sprintf("%d", plan.Targets)})
	changeLevel := charmui.EventSuccess
	if len(plan.Changes) > 0 {
		changeLevel = charmui.EventWarning
	}
	charmui.PrintStatusLine(writer, renderer, charmui.StatusLine{Level: changeLevel, Label: "changes", Value: fmt.Sprintf("%d", len(plan.Changes))})
	groupsByCategory := map[string][]charmui.DetailRow{}
	for _, change := range plan.Changes {
		groupsByCategory[change.Category] = append(groupsByCategory[change.Category], charmui.DetailRow{
			Level: charmui.EventWarning, Label: change.Name, Value: change.Current + " → " + change.Latest,
			Details: []string{change.Dependency + " · " + change.File},
		})
	}
	var groups []charmui.DetailGroup
	titles := map[string]string{"chart": "Charts", "image": "Images", "build": "Builds"}
	for _, category := range []string{"chart", "image", "build"} {
		if rows := groupsByCategory[category]; len(rows) > 0 {
			groups = append(groups, charmui.DetailGroup{Title: titles[category], Rows: rows})
		}
	}
	if len(groups) > 0 {
		charmui.PrintGroupedDetails(writer, renderer, charmui.GroupedDetails{Title: "Changes", Groups: groups})
	}
	if len(plan.Unresolved) > 0 {
		charmui.PrintRisks(writer, renderer, []charmui.Risk{{Level: charmui.RiskWarning, Message: fmt.Sprintf("%d dependency target(s) could not be resolved", len(plan.Unresolved))}})
	}
}

func newGetCommand(state *commandState) *cobra.Command {
	cmd := &cobra.Command{Use: "get", Short: "Show concise homelab resource state"}
	cmd.AddCommand(newGetNodesCommand(state), newGetClusterCommand(state))
	return cmd
}

func newGetNodesCommand(state *commandState) *cobra.Command {
	selector := charmoutput.NewSelector(charmoutput.Human, charmoutput.Human, charmoutput.Wide, charmoutput.JSON, charmoutput.YAML, charmoutput.Name)
	cmd := &cobra.Command{
		Use:   "nodes",
		Short: "Show declared node inventory and health",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := selector.Format()
			if err != nil {
				return err
			}
			nodes, reports, _, err := state.collectReports(cmd.Context(), "")
			if err != nil {
				return err
			}
			result := make([]nodeSummary, 0, len(nodes))
			for i, declared := range nodes {
				result = append(result, summarizeNode(declared, reports[i]))
			}
			return charmoutput.Write(state.runtime.Streams.Out, format, result, charmoutput.Renderers[[]nodeSummary]{
				Human: renderNodeSummaries,
				Wide:  renderNodeSummariesWide,
				Name:  renderNodeSummaryNames,
			})
		},
	}
	selector.AddFlags(cmd)
	return cmd
}

func newGetClusterCommand(state *commandState) *cobra.Command {
	selector := charmoutput.NewSelector(charmoutput.Human, charmoutput.Human, charmoutput.Wide, charmoutput.JSON, charmoutput.YAML, charmoutput.Name)
	cmd := &cobra.Command{
		Use:   "cluster",
		Short: "Show concise cluster state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := selector.Format()
			if err != nil {
				return err
			}
			_, reports, cfg, err := state.collectReports(cmd.Context(), "")
			if err != nil {
				return err
			}
			result := summarizeCluster(cfg, reports)
			return charmoutput.Write(state.runtime.Streams.Out, format, result, charmoutput.Renderers[clusterSummary]{
				Human: renderClusterSummary,
				Wide:  renderClusterSummary,
				Name: func(w io.Writer, value clusterSummary) error {
					_, err := fmt.Fprintf(w, "cluster/%s\n", value.Target)
					return err
				},
			})
		},
	}
	selector.AddFlags(cmd)
	return cmd
}

func newDescribeCommand(state *commandState) *cobra.Command {
	cmd := &cobra.Command{Use: "describe", Short: "Show detailed homelab resource state"}
	cmd.AddCommand(newDescribeNodeCommand(state), newDescribeClusterCommand(state))
	return cmd
}

func newDescribeNodeCommand(state *commandState) *cobra.Command {
	selector := charmoutput.NewSelector(charmoutput.Human, charmoutput.Human, charmoutput.JSON, charmoutput.YAML)
	cmd := &cobra.Command{
		Use:   "node [NAME]",
		Short: "Describe one node using the complete layered status model",
		Args: func(_ *cobra.Command, args []string) error {
			if err := cobra.MaximumNArgs(1)(nil, args); err != nil {
				return charmcli.Usage(err)
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := selector.Format()
			if err != nil {
				return err
			}
			name, err := state.selectNode(cmd.Context(), cli.KindNodeStatus, args)
			if err != nil {
				return err
			}
			_, reports, _, err := state.collectReports(cmd.Context(), name)
			if err != nil {
				return err
			}
			report := reports[0]
			err = charmoutput.Write(state.runtime.Streams.Out, format, report, charmoutput.Renderers[*status.Report]{
				Human: func(w io.Writer, value *status.Report) error {
					value.PrintHumanWidth(w, state.runtime.Capabilities.Width)
					return nil
				},
			})
			if err != nil {
				return err
			}
			if report.HasRequiredFailures() {
				return charmcli.Exit(1)
			}
			return nil
		},
	}
	selector.AddFlags(cmd)
	return cmd
}

func newDescribeClusterCommand(state *commandState) *cobra.Command {
	selector := charmoutput.NewSelector(charmoutput.Human, charmoutput.Human, charmoutput.JSON, charmoutput.YAML)
	cmd := &cobra.Command{
		Use:   "cluster",
		Short: "Describe the resolved cluster target and all node layers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := selector.Format()
			if err != nil {
				return err
			}
			_, reports, cfg, err := state.collectReports(cmd.Context(), "")
			if err != nil {
				return err
			}
			result := clusterDetail{
				Target: cfg.Target, KubernetesVersion: cfg.KubernetesVersion, APIFQDN: cfg.APIFQDN,
				GitopsRepo: cfg.GitopsRepo, GitopsRevision: cfg.GitopsRevision, Nodes: reports,
			}
			return charmoutput.Write(state.runtime.Streams.Out, format, result, charmoutput.Renderers[clusterDetail]{Human: renderClusterDetail})
		},
	}
	selector.AddFlags(cmd)
	return cmd
}

func newApplyCommand(state *commandState) *cobra.Command {
	cmd := &cobra.Command{Use: "apply", Short: "Converge declared homelab resources"}
	cmd.AddCommand(newApplyNodeCommand(state), newApplyClusterCommand(state), newApplyOKECommand(state))
	return cmd
}

func newApplyNodeCommand(state *commandState) *cobra.Command {
	var yes, dryRun, raiseSpotBid, enroll, recoverKubelet, crioOnly bool
	var imageGuardHost string
	selector := charmoutput.NewSelector(charmoutput.Human, charmoutput.Human, charmoutput.JSON, charmoutput.YAML)
	cmd := &cobra.Command{
		Use:   "node [NAME]",
		Short: "Converge a declared node as create, recover, update, replace, or noop",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 1 {
				return charmcli.Usage(fmt.Errorf("apply node accepts at most one node name"))
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := selector.Format()
			if err != nil {
				return err
			}
			if crioOnly {
				if enroll || recoverKubelet {
					return fmt.Errorf("--crio-only cannot be combined with other host operations")
				}
				return crioNode(cmd.Context(), state, args, imageGuardHost, !dryRun, format)
			}
			opts, cfg, err := state.resolve(cli.KindNodeApply)
			if err != nil {
				return err
			}
			opts.Enroll = enroll
			opts.Recover = recoverKubelet
			name, err := state.selectNode(cmd.Context(), cli.KindNodeApply, args)
			if err != nil {
				return err
			}
			declared, err := loadNode(opts.PlatformFile, name)
			if err != nil {
				return err
			}
			if declared.Provider == config.ProviderOCI {
				platform, loadErr := loadPlatform(opts.PlatformFile)
				if loadErr != nil {
					return loadErr
				}
				for _, target := range platform.Targets {
					if target.OCI != nil {
						return fmt.Errorf("OCI worker %s belongs to OKE; use apply oke instead of creating a standalone VM", declared.Name)
					}
				}
			}
			if err := opts.ValidateNodeGuard(declared); err != nil {
				return charmcli.Failure(err)
			}
			runtime, err := compose(cmd.Context(), opts, declared, cfg, state.runtime.Streams.Err)
			if err != nil {
				return err
			}

			var plan *node.ApplyPlan
			if err := charmui.Activity(cmd.Context(), state.runtime, "Plan node "+declared.Name, func(ctx context.Context) error {
				var planErr error
				plan, planErr = runtime.Applier.Plan(ctx, declared)
				return planErr
			}); err != nil {
				return err
			}
			if dryRun {
				return renderApplyNode(state.runtime.Streams.Out, format, applyNodeOutput{Name: declared.Name, Action: plan.Action, Fields: plan.Fields, DryRun: true})
			}
			printNodeOperationPlan(state.runtime.Streams.Err, declared.Name, plan)
			if plan.Action == "recover" && declared.Provider == config.ProviderSpot {
				if err := runtime.Applier.PreflightRecoveryPermissions(cmd.Context(), declared.Name); err != nil {
					return err
				}
				assessment, assessErr := runtime.Applier.AssessRecovery(cmd.Context(), declared)
				if assessErr != nil {
					return assessErr
				}
				if !assessment.Assigned && spotBidBelowMarket(declared.Placement.BidPrice, assessment.MarketPrice) {
					confirmed, confirmErr := charmui.Confirm(cmd.Context(), state.runtime, charmui.ConfirmOptions{
						Title:       "Raise Spot bid to market price?",
						Description: fmt.Sprintf("Cloudspace API: %s (%s); won %d/%d. platform.yaml: $%s/h; current market: %s/h. Rackspace charges the market price while it stays at or below the bid. On yes, platform.yaml and the Spot pool will both be set to market price.", assessment.CloudspaceStatus, assessment.CloudspaceMessage, assessment.WonCount, assessment.Desired, declared.Placement.BidPrice, assessment.MarketPrice),
						Default:     false,
						Bypass:      raiseSpotBid,
						Affirmative: "Raise bid",
						Negative:    "Keep bid",
					})
					if errors.Is(confirmErr, charmui.ErrNonInteractive) {
						return charmcli.Usage(fmt.Errorf("Spot has no assigned server: cloudspace status %q (%s), pool bid status %s, won %d/%d, API bid %s, declared bid $%s/h, market %s/h; rerun interactively to review or pass --raise-spot-bid-to-market to approve raising both bids",
							assessment.CloudspaceStatus, assessment.CloudspaceMessage, assessment.BidStatus, assessment.WonCount, assessment.Desired, assessment.PoolBid, declared.Placement.BidPrice, assessment.MarketPrice))
					}
					if confirmErr != nil {
						return confirmErr
					}
					if !confirmed {
						return fmt.Errorf("recovery stopped; Spot bid remains %s/h and Kubernetes state was not changed", declared.Placement.BidPrice)
					}
					marketBid := strings.TrimPrefix(strings.TrimSpace(assessment.MarketPrice), "$")
					if err := config.SetSpotBid(cfg.PlatformFile, declared.Name, declared.Placement.BidPrice, marketBid); err != nil {
						return err
					}
					declared.Placement.BidPrice = marketBid
					if err := charmui.Activity(cmd.Context(), state.runtime, "Raise Spot bid", func(ctx context.Context) error {
						return runtime.Applier.Provider.Update(ctx, declared)
					}); err != nil {
						return fmt.Errorf("platform.yaml now declares Spot bid $%s/h, but updating the Spot pool failed: %w", marketBid, err)
					}
					if err := charmui.Activity(cmd.Context(), state.runtime, "Wait for Spot assignment", func(ctx context.Context) error {
						return runtime.Applier.WaitForSpotAssignment(ctx, declared, 3*time.Minute)
					}); err != nil {
						return err
					}
					if err := charmui.Activity(cmd.Context(), state.runtime, "Replan node "+declared.Name, func(ctx context.Context) error {
						var planErr error
						plan, planErr = runtime.Applier.Plan(ctx, declared)
						return planErr
					}); err != nil {
						return err
					}
					printNodeOperationPlan(state.runtime.Streams.Err, declared.Name, plan)
				} else if !assessment.Assigned {
					return fmt.Errorf("Spot pool has no assigned server: cloudspace status %q (%s), bid status %s, won %d/%d, API bid %s, declared bid $%s/h, current market %s/h; no bid increase is needed from the declared price, check Spot capacity and retry",
						assessment.CloudspaceStatus, assessment.CloudspaceMessage, assessment.BidStatus, assessment.WonCount, assessment.Desired, assessment.PoolBid, declared.Placement.BidPrice, assessment.MarketPrice)
				}
			}

			if plan.Action == "replace" || plan.Action == "recover" || plan.Action == "delete" {
				title := "Replace " + declared.Name + "?"
				description := "The existing node will be cordoned, drained and destroyed before recreation."
				if plan.Action == "delete" {
					title = "Delete " + declared.Name + "?"
					description = "The node will be drained and its provider instance and Kubernetes Node deleted without recreation. Node-exclusive provider resources and Fabrik identities will also be removed. Persistent data and shared infrastructure are retained."
				}
				if plan.Action == "recover" {
					title = "Recover " + declared.Name + "?"
					description = "Stale Kubernetes state will be removed and the existing Spot worker will be bootstrapped and rebooted."
				}
				err := charmui.ConfirmExact(cmd.Context(), state.runtime, charmui.ConfirmExactOptions{
					Title:       title,
					Description: description,
					Expected:    declared.Name,
					Placeholder: declared.Name,
					Bypass:      yes,
				})
				if errors.Is(err, charmui.ErrNonInteractive) {
					return charmcli.Usage(fmt.Errorf("%s requires --yes in non-interactive execution", plan.Action))
				}
				if err != nil {
					return err
				}
			}

			var applied *node.ApplyResult
			if workflow, ok := applyNodeWorkflow(plan.Action, declared.Name, declared.Provider); ok {
				var applyErr error
				applyErr = workflow.Run(cmd.Context(), state.runtime, func(ctx context.Context, progress charmui.Progress) error {
					runtime.Applier.Progress = nodeWorkflowProgress{progress: progress}
					applied, applyErr = runtime.Applier.ApplyPlanned(ctx, declared, *plan, true)
					return applyErr
				})
				if applyErr != nil {
					return applyErr
				}
			} else {
				var applyErr error
				applied, applyErr = runtime.Applier.ApplyPlanned(cmd.Context(), declared, *plan, true)
				if applyErr != nil {
					return applyErr
				}
			}
			if applied == nil {
				return fmt.Errorf("apply node %s returned no result", declared.Name)
			}
			if applied.Action == "" {
				return fmt.Errorf("apply node %s returned no action", declared.Name)
			}
			return renderApplyNode(state.runtime.Streams.Out, format, applyNodeOutput{
				Name: declared.Name, Action: applied.Action, Fields: applied.Fields,
				ProviderID: applied.ProviderID, IPv4: applied.PublicIPv4,
			})
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Approve a destructive replacement without interactive exact-name confirmation")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Plan convergence without mutating provider or Kubernetes state")
	cmd.Flags().BoolVar(&raiseSpotBid, "raise-spot-bid-to-market", false, "Confirm raising the declared Spot bid and pool bid to the current market price")
	cmd.Flags().BoolVar(&crioOnly, "crio-only", false, "Install declared CRI-O packages using Rig; restart when upgraded")
	cmd.Flags().StringVar(&imageGuardHost, "host-address", "", "Independent management address for host-only operations")
	cmd.Flags().BoolVar(&enroll, "enroll", false, "Explicitly enroll an existing Ubuntu host in the selected cluster")
	cmd.Flags().BoolVar(&recoverKubelet, "recover", false, "Restore the previous external-worker kubelet state")
	selector.AddFlags(cmd)
	return cmd
}

func spotBidBelowMarket(bid, market string) bool {
	parse := func(value string) (float64, error) {
		return strconv.ParseFloat(strings.TrimPrefix(strings.TrimSpace(value), "$"), 64)
	}
	currentBid, bidErr := parse(bid)
	marketPrice, marketErr := parse(market)
	return bidErr == nil && marketErr == nil && currentBid < marketPrice
}

// nodeWorkflowProgress is the small bridge required while wiring node's
// domain phases into CharmCLI. It prevents the node package from importing UI
// types.
type nodeWorkflowProgress struct{ progress charmui.Progress }

func (p nodeWorkflowProgress) Start(phase node.Phase) { p.progress.Start(string(phase)) }
func (p nodeWorkflowProgress) Succeed(phase node.Phase, details ...node.Detail) {
	p.progress.Succeed(string(phase), workflowDetails(details)...)
}
func (p nodeWorkflowProgress) Fail(phase node.Phase, err error) { p.progress.Fail(string(phase), err) }
func (p nodeWorkflowProgress) Skip(phase node.Phase, details ...node.Detail) {
	p.progress.Skip(string(phase), workflowDetails(details)...)
}

func workflowDetails(details []node.Detail) []charmui.Field {
	converted := make([]charmui.Field, 0, len(details))
	for _, detail := range details {
		converted = append(converted, charmui.Field{Label: detail.Label, Value: detail.Value})
	}
	return converted
}

func applyNodeWorkflow(action, name string, providers ...config.Provider) (charmui.Workflow, bool) {
	step := func(phase node.Phase, label string) charmui.WorkflowStep {
		return charmui.WorkflowStep{ID: string(phase), Label: label}
	}
	workflow := charmui.Workflow{Title: "Apply node  " + name}
	switch action {
	case "delete":
		workflow.Steps = []charmui.WorkflowStep{
			step(node.PhaseDrain, "Drain worker"),
			step(node.PhaseDeleteProvider, "Delete provider instance"),
			step(node.PhaseRemoveStalePods, "Remove stale pods"),
			step(node.PhaseDeleteStaleNode, "Delete Kubernetes Node"),
			step(node.PhaseCleanupResources, "Clean up provider resources and Fabrik identities"),
		}
	case "recover":
		workflow.Steps = []charmui.WorkflowStep{
			step(node.PhaseDetect, "Detect Spot worker"),
			step(node.PhaseRemoveStalePods, "Remove stale pods"),
			step(node.PhaseDeleteStaleNode, "Delete stale Node"),
			step(node.PhaseBootstrap, "Bootstrap worker"),
			step(node.PhaseHostConfig, "Apply host configuration"),
			step(node.PhaseWaitKubernetes, "Wait for Kubernetes"),
			step(node.PhaseWaitDataplane, "Wait for Cilium"),
		}
	case "replace":
		if len(providers) > 0 && providers[0] == config.ProviderOCI {
			workflow.Steps = []charmui.WorkflowStep{
				step(node.PhaseDetect, "Detect worker state"),
				step(node.PhaseDrain, "Drain worker"),
				step(node.PhaseRemoveStalePods, "Remove stale pods"),
				step(node.PhaseDeleteStaleNode, "Delete stale Node"),
				step(node.PhaseReplaceProvider, "Replace OCI worker instance"),
				step(node.PhaseHostConfig, "Apply host configuration"),
				step(node.PhaseWaitKubernetes, "Wait for Kubernetes"),
				step(node.PhaseWaitDataplane, "Wait for Cilium"),
			}
			break
		}
		workflow.Steps = []charmui.WorkflowStep{
			step(node.PhaseDetect, "Detect worker state"),
			step(node.PhaseDrain, "Drain worker"),
			step(node.PhaseDeleteProvider, "Delete provider instance"),
			step(node.PhaseRemoveStalePods, "Remove stale pods"),
			step(node.PhaseDeleteStaleNode, "Delete stale Node"),
			step(node.PhaseWaitReplacement, "Wait for replacement"),
			step(node.PhaseHostConfig, "Apply host configuration"),
			step(node.PhaseWaitKubernetes, "Wait for Kubernetes"),
			step(node.PhaseWaitDataplane, "Wait for Cilium"),
		}
	case "create":
		workflow.Steps = []charmui.WorkflowStep{
			step(node.PhaseWaitReplacement, "Wait for provider worker"),
			step(node.PhaseHostConfig, "Apply host configuration"),
			step(node.PhaseWaitKubernetes, "Wait for Kubernetes"),
			step(node.PhaseWaitDataplane, "Wait for Cilium"),
		}
	default:
		return charmui.Workflow{}, false
	}
	return workflow, true
}

func newApplyClusterCommand(state *commandState) *cobra.Command {
	var fromPhase, toPhase string
	cmd := &cobra.Command{
		Use:   "cluster",
		Short: "Converge the repository cluster through the bootstrap phase contract",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts, cfg, err := state.resolve(cli.KindClusterBootstrap)
			if err != nil {
				return err
			}
			phases, err := cluster.PhaseRange(fromPhase, toPhase)
			if err != nil {
				return charmcli.Usage(err)
			}
			opts.Phases = phases
			printClusterOperationPlan(state.runtime.Streams.Err, cfg.Target, phases)
			runtime, err := compose(cmd.Context(), opts, config.Node{}, cfg, state.runtime.Streams.Err)
			if err != nil {
				return err
			}
			runtime.Bootstrap.Prompt = charmTokenPrompter{runtime: state.runtime}
			runtime.Bootstrap.Interactive = state.runtime.Capabilities.Interactive
			if err := runtime.Bootstrap.Run(cmd.Context(), opts.Phases); err != nil {
				return err
			}
			_, err = fmt.Fprintf(state.runtime.Streams.Out, "cluster/%s applied\n", cfg.Target)
			return err
		},
	}
	cmd.Flags().StringVar(&fromPhase, "from-phase", "", "First bootstrap phase to run ("+cluster.PhaseNames()+")")
	cmd.Flags().StringVar(&toPhase, "to-phase", "", "Last bootstrap phase to run")
	return cmd
}

func newDoctorCommand(state *commandState) *cobra.Command {
	selector := charmoutput.NewSelector(charmoutput.Human, charmoutput.Human, charmoutput.JSON, charmoutput.YAML)
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Diagnose declared node health and drift",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := selector.Format()
			if err != nil {
				return err
			}
			_, reports, _, err := state.collectReports(cmd.Context(), "")
			if err != nil {
				return err
			}
			result := buildDoctorResult(reports)
			if err := charmoutput.Write(state.runtime.Streams.Out, format, result, charmoutput.Renderers[doctorResult]{Human: renderDoctor}); err != nil {
				return err
			}
			if result.Errors > 0 {
				return charmcli.Exit(1)
			}
			return nil
		},
	}
	selector.AddFlags(cmd)
	return cmd
}

func (state *commandState) resolve(kind cli.Kind) (cli.Options, *bootstrap.Config, error) {
	opts := cli.Options{
		Kind: kind, Kubeconfig: state.kubeconfig, PlatformFile: state.platformFile,
		RepoRoot: state.repoRoot, Timeout: state.timeout,
	}
	if opts.Kubeconfig != "" {
		resolved, err := kube.ResolvePath(opts.Kubeconfig)
		if err != nil {
			return cli.Options{}, nil, err
		}
		opts.Kubeconfig = resolved
	}
	repoRoot, err := filepath.Abs(opts.RepoRoot)
	if err != nil {
		return cli.Options{}, nil, fmt.Errorf("resolve repo root: %w", err)
	}
	opts.RepoRoot = repoRoot
	targets := bootstrap.NewTargets(repoRoot)
	target, err := targets.SingleTarget()
	if err != nil {
		return cli.Options{}, nil, err
	}
	cfg, err := bootstrap.ResolveConfig(&bootstrap.RawConfig{
		Target: target, KubeconfigPath: opts.Kubeconfig, PlatformFile: opts.PlatformFile,
		RepoRoot: repoRoot, Timeout: opts.Timeout,
	}, targets)
	if err != nil {
		return cli.Options{}, nil, err
	}
	return opts, cfg, nil
}

func (state *commandState) collectReports(ctx context.Context, name string) ([]config.Node, []*status.Report, *bootstrap.Config, error) {
	opts, cfg, err := state.resolve(cli.KindNodeStatus)
	if err != nil {
		return nil, nil, nil, err
	}
	nodes, err := loadNodes(opts.PlatformFile, name)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(nodes) == 0 {
		return nil, nil, nil, errors.New("no nodes declared")
	}
	reports := make([]*status.Report, len(nodes))
	var (
		firstErr error
		mu       sync.Mutex
		wg       sync.WaitGroup
	)
	for i, declared := range nodes {
		if err := opts.ValidateNodeGuard(declared); err != nil {
			return nil, nil, nil, err
		}
		wg.Add(1)
		go func(i int, declared config.Node) {
			defer wg.Done()
			domainRuntime, err := compose(ctx, opts, declared, cfg, state.runtime.Streams.Err)
			if err == nil {
				reports[i] = domainRuntime.Status.Check(ctx, declared)
				return
			}
			mu.Lock()
			if firstErr == nil {
				firstErr = err
			}
			mu.Unlock()
		}(i, declared)
	}
	if err := charmui.Activity(ctx, state.runtime, fmt.Sprintf("Inspect %d nodes", len(nodes)), func(activityCtx context.Context) error {
		wg.Wait()
		if firstErr != nil {
			return firstErr
		}
		return activityCtx.Err()
	}); err != nil {
		return nil, nil, nil, err
	}
	return nodes, reports, cfg, nil
}

func (state *commandState) selectNode(ctx context.Context, kind cli.Kind, args []string) (string, error) {
	if len(args) == 1 {
		return args[0], nil
	}
	if !state.runtime.Capabilities.Interactive {
		return "", charmcli.Usage(errors.New("node name is required in non-interactive execution"))
	}
	opts, _, err := state.resolve(kind)
	if err != nil {
		return "", err
	}
	nodes, err := loadNodes(opts.PlatformFile, "")
	if err != nil {
		return "", err
	}
	options := make([]charmui.Option[string], 0, len(nodes))
	for _, node := range nodes {
		options = append(options, charmui.Option[string]{Label: node.Name + " · " + string(node.Provider) + " · " + string(node.Lifecycle), Value: node.Name})
	}
	if len(options) == 0 {
		return "", errors.New("no selectable nodes declared")
	}
	return charmui.Select(ctx, state.runtime, charmui.SelectOptions[string]{
		Title:       "Select node",
		Description: "Choose the declared node to inspect or apply.",
		Options:     options,
		Initial:     options[0].Value,
		Filtering:   len(options) > 5,
	})
}

type charmTokenPrompter struct{ runtime *charmcli.Runtime }

func (p charmTokenPrompter) DopplerServiceToken(ctx context.Context) (string, error) {
	if value := strings.TrimSpace(os.Getenv("HOMELABCTL_DOPPLER_TOKEN")); value != "" {
		return value, nil
	}
	return charmui.Secret(ctx, p.runtime, charmui.SecretOptions{
		Title:       "Doppler service token",
		Description: "Enter the service token used to seed External Secrets.",
		Placeholder: "dp.st.…",
		Validate: func(value string) error {
			if strings.TrimSpace(value) == "" {
				return errors.New("token cannot be empty")
			}
			return nil
		},
	})
}

type nodeSummary struct {
	Name       string `json:"name" yaml:"name"`
	Provider   string `json:"provider" yaml:"provider"`
	Lifecycle  string `json:"lifecycle" yaml:"lifecycle"`
	Health     string `json:"health" yaml:"health"`
	Server     string `json:"server" yaml:"server"`
	Kubernetes string `json:"kubernetes" yaml:"kubernetes"`
	Cilium     string `json:"cilium" yaml:"cilium"`
	SSH        string `json:"ssh,omitempty" yaml:"ssh,omitempty"`
	Host       string `json:"host,omitempty" yaml:"host,omitempty"`
	Workloads  string `json:"workloads,omitempty" yaml:"workloads,omitempty"`
}

func summarizeNode(declared config.Node, report *status.Report) nodeSummary {
	return nodeSummary{
		Name: declared.Name, Provider: string(declared.Provider), Lifecycle: string(declared.Lifecycle),
		Health: overallHealth(report), Server: report.Provider.State, Kubernetes: report.Kubernetes.State,
		Cilium: report.Cilium.State, SSH: report.SSH.State,
		Host: report.Host.State, Workloads: report.Workloads.State,
	}
}

func overallHealth(report *status.Report) string {
	layers := []status.Layer{report.Provider, report.SSH, report.Host, report.Kubernetes, report.Labels, report.Workloads, report.Cilium}
	warning := false
	for _, layer := range layers {
		switch layer.State {
		case status.StateFailed, status.StateUnavailable:
			return "Error"
		case status.StateDrift:
			warning = true
		}
	}
	if warning {
		return "Warning"
	}
	return "Healthy"
}

func renderNodeSummaries(w io.Writer, values []nodeSummary) error {
	return renderNodeTable(w, values, false)
}

func renderNodeSummariesWide(w io.Writer, values []nodeSummary) error {
	return renderNodeTable(w, values, true)
}

func renderNodeTable(w io.Writer, values []nodeSummary, wide bool) error {
	r := charmrender.New(w)
	var headers []string
	if wide {
		headers = []string{"NAME", "PROVIDER", "LIFECYCLE", "HEALTH", "SERVER", "KUBERNETES", "SSH", "HOST", "WORKLOADS", "CILIUM"}
	} else {
		headers = []string{"NAME", "PROVIDER", "LIFECYCLE", "HEALTH", "KUBERNETES", "CILIUM"}
	}
	rows := make([][]charmrender.Cell, 0, len(values))
	for _, value := range values {
		if wide {
			rows = append(rows, []charmrender.Cell{
				charmrender.Text(value.Name), charmrender.Text(value.Provider), charmrender.Text(value.Lifecycle), healthCell(value.Health),
				charmrender.Text(value.Server), charmrender.Text(value.Kubernetes), charmrender.Text(value.SSH), charmrender.Text(value.Host), charmrender.Text(value.Workloads), charmrender.Text(value.Cilium),
			})
		} else {
			rows = append(rows, []charmrender.Cell{
				charmrender.Text(value.Name), charmrender.Text(value.Provider), charmrender.Text(value.Lifecycle), healthCell(value.Health),
				charmrender.Text(value.Kubernetes), charmrender.Text(value.Cilium),
			})
		}
	}
	return r.Table(w, charmrender.Table{Headers: headers, Rows: rows})
}

func healthCell(value string) charmrender.Cell {
	switch value {
	case "Healthy":
		return charmrender.Styled(value, charmrender.ToneSuccess)
	case "Warning":
		return charmrender.Styled(value, charmrender.ToneWarning)
	case "Error":
		return charmrender.Styled(value, charmrender.ToneError)
	default:
		return charmrender.Text(value)
	}
}

func renderNodeSummaryNames(w io.Writer, values []nodeSummary) error {
	for _, value := range values {
		if _, err := fmt.Fprintf(w, "node/%s\n", value.Name); err != nil {
			return err
		}
	}
	return nil
}

type clusterSummary struct {
	Target            string `json:"target" yaml:"target"`
	KubernetesVersion string `json:"kubernetesVersion" yaml:"kubernetesVersion"`
	Nodes             int    `json:"nodes" yaml:"nodes"`
	Healthy           int    `json:"healthy" yaml:"healthy"`
	Warnings          int    `json:"warnings" yaml:"warnings"`
	Errors            int    `json:"errors" yaml:"errors"`
	Health            string `json:"health" yaml:"health"`
}

func summarizeCluster(cfg *bootstrap.Config, reports []*status.Report) clusterSummary {
	result := clusterSummary{Target: cfg.Target, KubernetesVersion: cfg.KubernetesVersion, Nodes: len(reports), Health: "Healthy"}
	for _, report := range reports {
		switch overallHealth(report) {
		case "Error":
			result.Errors++
		case "Warning":
			result.Warnings++
		default:
			result.Healthy++
		}
	}
	if result.Errors > 0 {
		result.Health = "Error"
	} else if result.Warnings > 0 {
		result.Health = "Warning"
	}
	return result
}

func renderClusterSummary(w io.Writer, value clusterSummary) error {
	r := charmrender.New(w)
	_, err := fmt.Fprintf(w, "%s\n\nTarget              %s\nKubernetes version  %s\nNodes               %d\nHealth              %s\nHealthy             %d\nWarnings            %d\nErrors              %d\n",
		r.Title("Cluster"), value.Target, value.KubernetesVersion, value.Nodes, styleHealth(r, value.Health), value.Healthy, value.Warnings, value.Errors)
	return err
}

type clusterDetail struct {
	Target            string           `json:"target" yaml:"target"`
	KubernetesVersion string           `json:"kubernetesVersion" yaml:"kubernetesVersion"`
	APIFQDN           string           `json:"apiFQDN" yaml:"apiFQDN"`
	GitopsRepo        string           `json:"gitopsRepo" yaml:"gitopsRepo"`
	GitopsRevision    string           `json:"gitopsRevision" yaml:"gitopsRevision"`
	Nodes             []*status.Report `json:"nodes" yaml:"nodes"`
}

func renderClusterDetail(w io.Writer, value clusterDetail) error {
	r := charmrender.New(w)
	if _, err := fmt.Fprintf(w, "%s\n\nTarget              %s\nKubernetes version  %s\nAPI                  %s\nGitOps               %s @ %s\nNodes                %d\n",
		r.Title("Cluster"), value.Target, value.KubernetesVersion, value.APIFQDN, value.GitopsRepo, value.GitopsRevision, len(value.Nodes)); err != nil {
		return err
	}
	for _, report := range value.Nodes {
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		report.PrintHuman(w)
	}
	return nil
}

type applyNodeOutput struct {
	Name       string   `json:"name" yaml:"name"`
	Action     string   `json:"action" yaml:"action"`
	Fields     []string `json:"fields,omitempty" yaml:"fields,omitempty"`
	ProviderID string   `json:"providerID,omitempty" yaml:"providerID,omitempty"`
	IPv4       string   `json:"ipv4,omitempty" yaml:"ipv4,omitempty"`
	DryRun     bool     `json:"dryRun,omitempty" yaml:"dryRun,omitempty"`
}

func renderApplyNode(w io.Writer, format charmoutput.Format, value applyNodeOutput) error {
	return charmoutput.Write(w, format, value, charmoutput.Renderers[applyNodeOutput]{Human: func(w io.Writer, result applyNodeOutput) error {
		r := charmrender.New(w)
		label := "Applied"
		if result.DryRun {
			label = "Plan"
		}
		_, err := fmt.Fprintf(w, "%s\n\nNode    %s\nAction  %s\n", r.Title(label), result.Name, result.Action)
		if err != nil {
			return err
		}
		if len(result.Fields) > 0 {
			if _, err = fmt.Fprintln(w, "Changes"); err != nil {
				return err
			}
			for _, field := range result.Fields {
				if _, err = fmt.Fprintf(w, "  - %s\n", field); err != nil {
					return err
				}
			}
		}
		return err
	}})
}

type doctorFinding struct {
	Severity string `json:"severity" yaml:"severity"`
	Node     string `json:"node" yaml:"node"`
	Layer    string `json:"layer" yaml:"layer"`
	State    string `json:"state" yaml:"state"`
	Message  string `json:"message,omitempty" yaml:"message,omitempty"`
}

type doctorResult struct {
	Errors   int             `json:"errors" yaml:"errors"`
	Warnings int             `json:"warnings" yaml:"warnings"`
	Findings []doctorFinding `json:"findings" yaml:"findings"`
}

func buildDoctorResult(reports []*status.Report) doctorResult {
	result := doctorResult{}
	for _, report := range reports {
		layers := []struct {
			name  string
			layer status.Layer
		}{
			{"server", report.Provider}, {"ssh", report.SSH}, {"host", report.Host},
			{"kubernetes", report.Kubernetes}, {"labels", report.Labels},
			{"workloads", report.Workloads}, {"cilium", report.Cilium},
		}
		for _, item := range layers {
			severity := ""
			switch item.layer.State {
			case status.StateFailed, status.StateUnavailable:
				severity = "error"
				result.Errors++
			case status.StateDrift:
				severity = "warning"
				result.Warnings++
			}
			if severity != "" {
				result.Findings = append(result.Findings, doctorFinding{Severity: severity, Node: report.Name, Layer: item.name, State: item.layer.State, Message: item.layer.Error})
			}
		}
	}
	return result
}

func renderDoctor(w io.Writer, result doctorResult) error {
	r := charmrender.New(w)
	if len(result.Findings) == 0 {
		_, err := fmt.Fprintf(w, "%s\n\n%s\n", r.Title("Homelab Doctor"), r.Success("Healthy — no hard failures or drift found."))
		return err
	}
	if _, err := fmt.Fprintf(w, "%s\n\n", r.Title("Homelab Doctor")); err != nil {
		return err
	}
	for _, finding := range result.Findings {
		label := r.Warning("WARN")
		if finding.Severity == "error" {
			label = r.Error("ERROR")
		}
		if _, err := fmt.Fprintf(w, "%s  %s  %s  %s", label, finding.Node, finding.Layer, finding.State); err != nil {
			return err
		}
		if finding.Message != "" {
			if _, err := fmt.Fprintf(w, " — %s", finding.Message); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(w, "\n%d error(s), %d warning(s)\n", result.Errors, result.Warnings)
	return err
}

func styleHealth(r charmrender.Renderer, value string) string {
	switch value {
	case "Healthy":
		return r.Success(value)
	case "Warning":
		return r.Warning(value)
	case "Error":
		return r.Error(value)
	default:
		return value
	}
}

func loadPlatform(path string) (config.Platform, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return config.Platform{}, fmt.Errorf("resolve platform file: %w", err)
	}
	return config.LoadFile(abs)
}

func loadNode(path, name string) (config.Node, error) {
	platform, err := loadPlatform(path)
	if err != nil {
		return config.Node{}, err
	}
	return platform.Node(name)
}

func loadNodes(path, name string) ([]config.Node, error) {
	platform, err := loadPlatform(path)
	if err != nil {
		return nil, err
	}
	if name == "" {
		return platform.Nodes, nil
	}
	declared, err := platform.Node(name)
	if err != nil {
		return nil, err
	}
	return []config.Node{declared}, nil
}

// Buildkite and other CI runners already use fresh checkouts; only local
// operators and agents synchronize their reusable sibling GitOps checkout.
func localGitOpsSyncEnabled() bool {
	for _, key := range []string{"CI", "BUILDKITE", "GITHUB_ACTIONS", "GITLAB_CI"} {
		value := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
		if value == "true" || value == "1" {
			return false
		}
	}
	return true
}
