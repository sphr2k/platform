package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/spf13/cobra"
	"github.com/sphr2k/charmcli"
	charmoperation "github.com/sphr2k/charmcli/operation"
	charmoutput "github.com/sphr2k/charmcli/output"
	charmrender "github.com/sphr2k/charmcli/render"
	charmui "github.com/sphr2k/charmcli/ui"
	"github.com/sphr2k/platform/projects/homelabctl/internal/bootstrap"
	"github.com/sphr2k/platform/projects/homelabctl/internal/cli"
	"github.com/sphr2k/platform/projects/homelabctl/internal/cluster"
	gitopsdomain "github.com/sphr2k/platform/projects/homelabctl/internal/gitops"
	"github.com/sphr2k/platform/projects/homelabctl/internal/node"
	updates "github.com/sphr2k/platform/projects/homelabctl/internal/update"
)

func configureUnifiedCommands(root *cobra.Command, state *commandState) {
	root.AddCommand(newPlanCommand(state))
	if get, _, err := root.Find([]string{"get"}); err == nil {
		get.AddCommand(newGetGitOpsCommand(state))
	}
	if describe, _, err := root.Find([]string{"describe"}); err == nil {
		describe.AddCommand(newDescribeGitOpsCommand(state))
	}
	if apply, _, err := root.Find([]string{"apply"}); err == nil {
		apply.AddCommand(
			newInfrastructureCommand(state, true), newHostServiceCommand(state, true),
			newApplyGitOpsCommand(state), newApplyAppDependenciesCommand(state), newApplyPlatformComponentsCommand(state),
		)
	}

	// Compatibility surfaces remain executable, but disappear from normal help.
	deprecateCommand(root, []string{"gitops"}, "use 'homelabctl get gitops', 'homelabctl plan gitops', or 'homelabctl apply gitops'")
	deprecateCommand(root, []string{"gitops", "plan"}, "use 'homelabctl plan gitops'")
	deprecateCommand(root, []string{"gitops", "apply"}, "use 'homelabctl apply gitops'")
	deprecateCommand(root, []string{"update"}, "use 'homelabctl plan|apply <resource>'")
	deprecateCommand(root, []string{"update", "apps"}, "use 'homelabctl plan app-dependencies'")
	deprecateCommand(root, []string{"update", "apps", "apply"}, "use 'homelabctl apply app-dependencies'")
	deprecateCommand(root, []string{"update", "platform-components"}, "use 'homelabctl plan platform-components'")
	deprecateCommand(root, []string{"update", "platform-components", "apply"}, "use 'homelabctl apply platform-components'")
	if nodeApply, _, err := root.Find([]string{"apply", "node"}); err == nil {
		_ = nodeApply.Flags().MarkDeprecated("dry-run", "use 'homelabctl plan node NAME'")
	}
}

func deprecateCommand(root *cobra.Command, path []string, message string) {
	cmd, _, err := root.Find(path)
	if err != nil || cmd == root {
		return
	}
	cmd.Hidden = true
	cmd.Deprecated = message
}

type gitOpsSummary struct {
	SourceRevision   string `json:"sourceRevision" yaml:"sourceRevision"`
	CheckoutRevision string `json:"checkoutRevision" yaml:"checkoutRevision"`
	Branch           string `json:"branch" yaml:"branch"`
	Worktree         string `json:"worktree" yaml:"worktree"`
}

type gitOpsDetail struct {
	SourceRevision   string `json:"sourceRevision" yaml:"sourceRevision"`
	Checkout         string `json:"checkout" yaml:"checkout"`
	CheckoutRevision string `json:"checkoutRevision" yaml:"checkoutRevision"`
	Branch           string `json:"branch" yaml:"branch"`
	Worktree         string `json:"worktree" yaml:"worktree"`
	Repository       string `json:"repository" yaml:"repository"`
	Revision         string `json:"revision" yaml:"revision"`
}

func gitOpsState(state *commandState) gitOpsSummary {
	checkout := gitopsCheckout(state.repoRoot)
	worktree := gitValue(checkout, "status", "--porcelain")
	switch worktree {
	case "":
		worktree = "clean"
	case "unavailable":
	default:
		worktree = "dirty"
	}
	return gitOpsSummary{
		SourceRevision:   gitValue(state.repoRoot, "rev-parse", "--short", "HEAD"),
		CheckoutRevision: gitValue(checkout, "rev-parse", "--short", "HEAD"),
		Branch:           gitValue(checkout, "branch", "--show-current"),
		Worktree:         worktree,
	}
}

func newGetGitOpsCommand(state *commandState) *cobra.Command {
	selector := charmoutput.NewSelector(charmoutput.Human, charmoutput.Human, charmoutput.JSON, charmoutput.YAML, charmoutput.Name)
	cmd := &cobra.Command{
		Use:   "gitops",
		Short: "Show concise GitOps source and checkout state",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			format, err := selector.Format()
			if err != nil {
				return err
			}
			return charmoutput.Write(state.runtime.Streams.Out, format, gitOpsState(state), charmoutput.Renderers[gitOpsSummary]{
				Human: renderGitOpsSummary,
				Name: func(w io.Writer, _ gitOpsSummary) error {
					_, err := fmt.Fprintln(w, "gitops")
					return err
				},
			})
		},
	}
	selector.AddFlags(cmd)
	return cmd
}

func renderGitOpsSummary(w io.Writer, value gitOpsSummary) error {
	r := charmrender.New(w)
	_, err := fmt.Fprintf(w, "%s\n\nSource revision    %s\nCheckout revision  %s\nBranch             %s\nWorktree           %s\n",
		r.Title("GitOps"), value.SourceRevision, value.CheckoutRevision, value.Branch, value.Worktree)
	return err
}

func newDescribeGitOpsCommand(state *commandState) *cobra.Command {
	selector := charmoutput.NewSelector(charmoutput.Human, charmoutput.Human, charmoutput.JSON, charmoutput.YAML)
	cmd := &cobra.Command{
		Use:   "gitops",
		Short: "Describe configured GitOps source and checkout state",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			format, err := selector.Format()
			if err != nil {
				return err
			}
			domain, err := nativeGitOps(state, io.Discard, charmrender.New(io.Discard))
			if err != nil {
				return err
			}
			summary := gitOpsState(state)
			value := gitOpsDetail{
				SourceRevision: summary.SourceRevision, Checkout: gitopsCheckout(state.repoRoot),
				CheckoutRevision: summary.CheckoutRevision, Branch: summary.Branch, Worktree: summary.Worktree,
				Repository: domain.GitOpsRepo, Revision: domain.GitOpsRevision,
			}
			return charmoutput.Write(state.runtime.Streams.Out, format, value, charmoutput.Renderers[gitOpsDetail]{Human: renderGitOpsDetail})
		},
	}
	selector.AddFlags(cmd)
	return cmd
}

func renderGitOpsDetail(w io.Writer, value gitOpsDetail) error {
	r := charmrender.New(w)
	_, err := fmt.Fprintf(w, "%s\n\nRepository         %s\nRevision           %s\nSource revision    %s\nCheckout           %s\nCheckout revision  %s\nBranch             %s\nWorktree           %s\n",
		r.Title("GitOps"), value.Repository, value.Revision, value.SourceRevision, value.Checkout, value.CheckoutRevision, value.Branch, value.Worktree)
	return err
}

func newPlanCommand(state *commandState) *cobra.Command {
	cmd := &cobra.Command{Use: "plan", Short: "Preview homelab convergence without persistent mutation"}
	cmd.AddCommand(
		newInfrastructureCommand(state, false),
		newHostServiceCommand(state, false), newPlanClusterCommand(state), newPlanNodeCommand(state), newPlanGitOpsCommand(state),
		newPlanAppDependenciesCommand(state), newPlanPlatformComponentsCommand(state),
	)
	return cmd
}

func newPlanNodeCommand(state *commandState) *cobra.Command {
	var enroll, crioOnly bool
	var imageGuardHost string
	selector := charmoutput.NewSelector(charmoutput.Human, charmoutput.Human, charmoutput.JSON, charmoutput.YAML)
	cmd := &cobra.Command{
		Use:   "node [NAME]",
		Short: "Plan node convergence without mutation",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 1 {
				return charmcli.Usage(fmt.Errorf("plan node accepts at most one node name"))
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := selector.Format()
			if err != nil {
				return err
			}
			if crioOnly {
				if enroll {
					return fmt.Errorf("--crio-only cannot be combined with other host operations")
				}
				return crioNode(cmd.Context(), state, args, imageGuardHost, false, format)
			}
			opts, cfg, err := state.resolve(cli.KindNodeApply)
			if err != nil {
				return err
			}
			opts.Enroll = enroll
			name, err := state.selectNode(cmd.Context(), cli.KindNodeApply, args)
			if err != nil {
				return err
			}
			declared, err := loadNode(opts.PlatformFile, name)
			if err != nil {
				return err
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
			fields := plan.Details
			if len(fields) == 0 {
				fields = plan.Fields
			}
			return renderApplyNode(state.runtime.Streams.Out, format, applyNodeOutput{Name: declared.Name, Action: plan.Action, Fields: fields, DryRun: true})
		},
	}
	cmd.Flags().BoolVar(&crioOnly, "crio-only", false, "Plan declared CRI-O packages using Rig without Kubernetes")
	cmd.Flags().StringVar(&imageGuardHost, "host-address", "", "Independent management address for host-only operations")
	cmd.Flags().BoolVar(&enroll, "enroll", false, "Plan explicit enrollment of an existing Ubuntu host")
	selector.AddFlags(cmd)
	return cmd
}

func nodeOperationPlan(name string, plan *node.ApplyPlan) charmoperation.Plan {
	if plan == nil || plan.Action == "" || plan.Action == "noop" {
		return charmoperation.Plan{Summary: "node is already converged"}
	}
	details := plan.Details
	if len(details) == 0 {
		details = plan.Fields
	}
	result := charmoperation.Plan{
		Summary: fmt.Sprintf("%s node %s", plan.Action, name),
		Changes: []charmoperation.Change{{Resource: "node/" + name, Action: plan.Action, Details: append([]string(nil), details...)}},
	}
	if plan.Action == "replace" || plan.Action == "recover" || plan.Action == "delete" {
		result.Risks = append(result.Risks, charmoperation.Risk{Level: charmoperation.RiskDanger, Message: "node convergence is destructive and requires exact confirmation"})
	}
	return result
}

func printNodeOperationPlan(w io.Writer, name string, plan *node.ApplyPlan) {
	charmoperation.PrintPlan(w, charmrender.New(w), nodeOperationPlan(name, plan), charmoperation.RenderOptions{Title: "Node plan"})
}

func clusterOperationPlan(target string, phases []cluster.Phase) charmoperation.Plan {
	changes := make([]charmoperation.Change, 0, len(phases))
	for _, phase := range phases {
		changes = append(changes, charmoperation.Change{Resource: "cluster/" + target, Action: string(phase)})
	}
	return charmoperation.Plan{Summary: fmt.Sprintf("%d bootstrap phase(s) in canonical order", len(changes)), Changes: changes}
}

func printClusterOperationPlan(w io.Writer, target string, phases []cluster.Phase) {
	charmoperation.PrintPlan(w, charmrender.New(w), clusterOperationPlan(target, phases), charmoperation.RenderOptions{Title: "Cluster plan"})
}

func newPlanClusterCommand(state *commandState) *cobra.Command {
	var fromPhase, toPhase string
	cmd := &cobra.Command{
		Use:   "cluster",
		Short: "Preview ordered cluster bootstrap phases",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			_, cfg, err := state.resolve(cli.KindClusterBootstrap)
			if err != nil {
				return err
			}
			phases, err := cluster.PhaseRange(fromPhase, toPhase)
			if err != nil {
				return charmcli.Usage(err)
			}
			printClusterOperationPlan(state.runtime.Streams.Out, cfg.Target, phases)
			return nil
		},
	}
	cmd.Flags().StringVar(&fromPhase, "from-phase", "", "First bootstrap phase to plan ("+cluster.PhaseNames()+")")
	cmd.Flags().StringVar(&toPhase, "to-phase", "", "Last bootstrap phase to plan")
	return cmd
}

func gitOpsOperationPlan(changeSet gitopsdomain.ChangeSet) charmoperation.Plan {
	plan := charmoperation.Plan{Summary: fmt.Sprintf("%d added, %d modified, %d deleted", changeSet.Added, changeSet.Modified, changeSet.Deleted)}
	for _, path := range changeSet.Paths {
		plan.Changes = append(plan.Changes, charmoperation.Change{Resource: path, Action: "change"})
	}
	if len(plan.Changes) == 0 && changeSet.Added+changeSet.Modified+changeSet.Deleted > 0 {
		plan.Changes = append(plan.Changes, charmoperation.Change{Resource: "gitops", Action: "change"})
	}
	if changeSet.WarningRisk != "" {
		plan.Risks = append(plan.Risks, charmoperation.Risk{Level: charmoperation.RiskWarning, Message: changeSet.WarningRisk})
	}
	if changeSet.BlockingRisk != "" {
		plan.Risks = append(plan.Risks, charmoperation.Risk{Level: charmoperation.RiskDanger, Message: changeSet.BlockingRisk})
	}
	return plan
}

func newPlanGitOpsCommand(state *commandState) *cobra.Command {
	var output string
	var details, allowMassDeletions bool
	cmd := &cobra.Command{
		Use:   "gitops",
		Short: "Render, validate, and preview GitOps changes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			outRenderer := charmrender.New(state.runtime.Streams.Out)
			domain, err := nativeGitOps(state, state.runtime.Streams.Err, charmrender.New(state.runtime.Streams.Err))
			if err != nil {
				return err
			}
			domain.AllowMassDeletions = allowMassDeletions
			prepared, planErr := domain.Prepare(cmd.Context())
			var result gitopsdomain.PlanResult
			if prepared != nil {
				defer prepared.Close()
				result = prepared.PlanResult
			}
			printRenderSummary(state.runtime.Streams.Out, outRenderer, result.Render, details)
			charmoperation.PrintPlan(state.runtime.Streams.Out, outRenderer, gitOpsOperationPlan(result.ChangeSet), charmoperation.RenderOptions{Title: "GitOps plan", Context: []charmui.Field{{Label: "workspace", Value: state.repoRoot}}})
			if planErr != nil {
				return planErr
			}
			if output != "" {
				if err := exportGitOps(prepared.Workspace(), output); err != nil {
					return err
				}
			}
			if !state.runtime.Capabilities.Interactive || len(result.ChangeSet.Paths) == 0 {
				return nil
			}
			return reviewPreparedGitOps(cmd.Context(), prepared,
				func() (bool, error) {
					return charmui.Confirm(cmd.Context(), state.runtime, charmui.ConfirmOptions{
						Title:       "Review staged GitOps changes in $EDITOR or VS Code?",
						Description: "The temporary workspace is removed when the editor closes. No commit is created.",
						Default:     false, Affirmative: "Open VS Code", Negative: "Skip",
					})
				},
				func(path string) error { return openGitOpsReview(cmd.Context(), state.runtime.Streams.Err, path) },
			)
		},
	}
	cmd.Flags().StringVar(&output, "output", "", "Export rendered manifests and root application into a new directory")
	cmd.Flags().BoolVar(&details, "details", false, "Show rendered component phases")
	cmd.Flags().BoolVar(&allowMassDeletions, "allow-mass-deletions", false, "Override the GitOps render deletion limit for this invocation")
	return cmd
}

func reviewPreparedGitOps(ctx context.Context, prepared *gitopsdomain.PreparedPlan, confirm func() (bool, error), open func(string) error) error {
	if prepared == nil || len(prepared.ChangeSet.Paths) == 0 {
		return nil
	}
	confirmed, err := confirm()
	if err != nil || !confirmed {
		return err
	}
	if err := prepared.StageChanges(ctx); err != nil {
		return fmt.Errorf("stage temporary GitOps changes: %w", err)
	}
	return open(prepared.Workspace())
}

func openGitOpsReview(ctx context.Context, stderr io.Writer, path string) error {
	if editor := strings.Fields(os.Getenv("EDITOR")); len(editor) != 0 {
		return reviewPatch(ctx, editor, stderr, path)
	}
	code, err := exec.LookPath("code")
	if err != nil {
		return fmt.Errorf("VS Code command 'code' not found in PATH; install it from the VS Code Command Palette")
	}
	command := exec.CommandContext(ctx, code, "--wait", "--new-window", path)
	command.Stdout = stderr
	command.Stderr = stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("wait for VS Code GitOps review: %w", err)
	}
	return nil
}

func newApplyGitOpsCommand(state *commandState) *cobra.Command {
	var yes, details, refresh, allowMassDeletions bool
	cmd := &cobra.Command{
		Use:   "gitops",
		Short: "Apply the prepared GitOps render and publish it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			outRenderer := charmrender.New(state.runtime.Streams.Out)
			domain, err := nativeGitOps(state, state.runtime.Streams.Err, charmrender.New(state.runtime.Streams.Err))
			if err != nil {
				return err
			}
			domain.AllowMassDeletions = allowMassDeletions
			prepared, err := domain.Prepare(cmd.Context())
			if err != nil {
				return err
			}
			defer prepared.Close()
			plan := gitOpsOperationPlan(prepared.ChangeSet)
			printRenderSummary(state.runtime.Streams.Out, outRenderer, prepared.Render, details)
			charmoperation.PrintPlan(state.runtime.Streams.Out, outRenderer, plan, charmoperation.RenderOptions{Title: "GitOps plan", Context: []charmui.Field{{Label: "workspace", Value: state.repoRoot}}})
			if plan.Empty() {
				charmui.PrintOperationResult(state.runtime.Streams.Out, outRenderer, charmui.OperationResult{OK: true, Message: "no GitOps change to apply"})
				return nil
			}
			// Reuse plan's editor review of the *same* prepared
			// render before asking for final publication confirmation.
			if !yes && state.runtime.Capabilities.Interactive && len(prepared.ChangeSet.Paths) > 0 {
				if err := reviewPreparedGitOps(cmd.Context(), prepared,
					func() (bool, error) {
						return charmui.Confirm(cmd.Context(), state.runtime, charmui.ConfirmOptions{
							Title:       "Review staged GitOps changes in $EDITOR or VS Code?",
							Description: "Inspect the temporary render before confirming apply. The workspace is removed when the editor closes.",
							Default:     false, Affirmative: "Open VS Code", Negative: "Skip",
						})
					},
					func(path string) error { return openGitOpsReview(cmd.Context(), state.runtime.Streams.Err, path) },
				); err != nil {
					return err
				}
			}
			confirmed, err := charmoperation.ConfirmApply(cmd.Context(), state.runtime, plan, charmoperation.ConfirmOptions{
				Title: "Apply GitOps change?", Description: "This commits and pushes the prepared GitOps checkout.", Bypass: yes,
			})
			if err != nil {
				return err
			}
			if !confirmed {
				return charmcli.Exit(1)
			}
			result, err := domain.Publish(cmd.Context(), prepared)
			if err != nil {
				return err
			}
			var argo argoRefresh
			if refresh {
				argo, err = prepareArgoRefresh(state.kubeconfig, result.Render, result.ChangeSet)
				if err != nil {
					return fmt.Errorf("GitOps change was published, but Argo refresh could not be prepared: %w", err)
				}
				if err := argo.run(cmd.Context()); err != nil {
					return fmt.Errorf("GitOps change was published, but Argo refresh failed: %w", err)
				}
			}
			checkout := gitopsCheckout(state.repoRoot)
			message := "GitOps change applied"
			fields := []charmui.Field{
				{Label: "commit", Value: gitValue(checkout, "rev-parse", "--short", "HEAD")},
				{Label: "branch", Value: gitValue(checkout, "branch", "--show-current")},
				{Label: "paths", Value: fmt.Sprintf("%d", len(result.ChangeSet.Paths))},
			}
			if refresh {
				message = "GitOps change applied and Argo refresh requested"
				fields = append(fields,
					charmui.Field{Label: "application refresh requested", Value: refreshTargetNames(argo.targets.Applications)},
					charmui.Field{Label: "ApplicationSet refresh requested", Value: refreshTargetNames(argo.targets.ApplicationSets)},
				)
			}
			charmui.PrintOperationResult(state.runtime.Streams.Out, outRenderer, charmui.OperationResult{OK: true, Message: message, Fields: fields})
			return nil
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm without a terminal prompt")
	cmd.Flags().BoolVar(&details, "details", false, "Show rendered component phases")
	cmd.Flags().BoolVar(&refresh, "refresh", false, "Refresh affected Argo Applications and ApplicationSets")
	cmd.Flags().BoolVar(&allowMassDeletions, "allow-mass-deletions", false, "Override the GitOps render deletion limit for this invocation")
	return cmd
}

func appsOperationPlan(plan updates.AppsPlan) charmoperation.Plan {
	result := charmoperation.Plan{Summary: fmt.Sprintf("%d dependency change(s)", len(plan.Changes))}
	for _, change := range plan.Changes {
		result.Changes = append(result.Changes, charmoperation.Change{
			Resource: change.File, Action: "update",
			Details: []string{fmt.Sprintf("%s: %s → %s", change.Name, change.Current, change.Latest)},
		})
	}
	if len(plan.Unresolved) > 0 {
		result.Risks = append(result.Risks, charmoperation.Risk{Level: charmoperation.RiskWarning, Message: fmt.Sprintf("%d dependency target(s) could not be resolved", len(plan.Unresolved))})
	}
	return result
}

func appDependencyProgress(state *commandState) updates.Progress {
	return updateProgress(state.runtime.Streams.Err, charmrender.New(state.runtime.Streams.Err))
}

func newPlanAppDependenciesCommand(state *commandState) *cobra.Command {
	return &cobra.Command{
		Use:   "app-dependencies",
		Short: "Plan repository application dependency updates",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			domain := updates.AppsOperation{RepoRoot: state.repoRoot, Timeout: state.timeout}
			plan, err := domain.Plan(cmd.Context(), appDependencyProgress(state))
			if err != nil {
				return err
			}
			charmoperation.PrintPlan(state.runtime.Streams.Out, charmrender.New(state.runtime.Streams.Out), appsOperationPlan(plan), charmoperation.RenderOptions{Title: "Application dependency plan"})
			return nil
		},
	}
}

func newApplyAppDependenciesCommand(state *commandState) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "app-dependencies",
		Short: "Apply repository application dependency updates",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			renderer := charmrender.New(state.runtime.Streams.Out)
			domain := updates.AppsOperation{RepoRoot: state.repoRoot, Timeout: state.timeout}
			prepared, err := domain.Plan(cmd.Context(), appDependencyProgress(state))
			if err != nil {
				return err
			}
			plan := appsOperationPlan(prepared)
			charmoperation.PrintPlan(state.runtime.Streams.Out, renderer, plan, charmoperation.RenderOptions{Title: "Application dependency plan"})
			if plan.Empty() {
				charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: true, Message: "all application dependencies are current"})
				return nil
			}
			confirmed, err := charmoperation.ConfirmApply(cmd.Context(), state.runtime, plan, charmoperation.ConfirmOptions{
				Title: "Apply application updates?", Description: "This patches the dependency markers and synchronizes updated vendir sources.", Bypass: yes,
			})
			if err != nil {
				return err
			}
			if !confirmed {
				return charmcli.Exit(1)
			}
			result, err := domain.Apply(cmd.Context(), prepared)
			if err != nil {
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
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm without a terminal prompt")
	return cmd
}

func platformOperationPlan(plan updates.PlatformPlan) charmoperation.Plan {
	result := charmoperation.Plan{Summary: fmt.Sprintf("%d HPC consumers → %s", len(plan.Consumers), plan.Next)}
	if strings.HasPrefix(plan.Current, "mixed:") {
		result.Risks = append(result.Risks, charmoperation.Risk{Level: charmoperation.RiskWarning, Message: "HPC consumers currently use different bundle references"})
	}
	for _, change := range plan.Changes {
		result.Changes = append(result.Changes, charmoperation.Change{Resource: change.Path, Action: change.Action})
	}
	if len(result.Changes) > 0 {
		result.Risks = append(result.Risks, charmoperation.Risk{Level: charmoperation.RiskWarning, Message: "apply writes the prepared vendir/transform result into the source checkout"})
	}
	return result
}

func platformProgress(state *commandState) updates.Progress {
	return updateProgress(state.runtime.Streams.Err, charmrender.New(state.runtime.Streams.Err))
}

func newPlanPlatformComponentsCommand(state *commandState) *cobra.Command {
	return &cobra.Command{
		Use:   "platform-components",
		Short: "Resolve platform component updates in an isolated workspace",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			domain := updates.PlatformOperation{RepoRoot: state.repoRoot}
			prepared, err := domain.Prepare(cmd.Context(), platformProgress(state))
			if err != nil {
				return err
			}
			defer prepared.Close()
			printPlatformPlan(state.runtime.Streams.Out, charmrender.New(state.runtime.Streams.Out), prepared.Plan)
			return nil
		},
	}
}

func newApplyPlatformComponentsCommand(state *commandState) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "platform-components",
		Short: "Apply the prepared platform component update",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			renderer := charmrender.New(state.runtime.Streams.Out)
			domain := updates.PlatformOperation{RepoRoot: state.repoRoot}
			prepared, err := domain.Prepare(cmd.Context(), platformProgress(state))
			if err != nil {
				return err
			}
			defer prepared.Close()
			plan := platformOperationPlan(prepared.Plan)
			printPlatformPlan(state.runtime.Streams.Out, renderer, prepared.Plan)
			if plan.Empty() {
				charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: true, Message: "platform components already current"})
				return nil
			}
			confirmed, err := charmoperation.ConfirmApply(cmd.Context(), state.runtime, plan, charmoperation.ConfirmOptions{
				Title: "Apply platform component update?", Description: "This materializes the exact prepared Vendir result into the source checkout.", Bypass: yes,
			})
			if err != nil {
				return err
			}
			if !confirmed {
				return charmcli.Exit(1)
			}
			result, err := domain.ApplyPrepared(cmd.Context(), prepared, platformProgress(state))
			if err != nil {
				return err
			}
			charmui.PrintOperationResult(state.runtime.Streams.Out, renderer, charmui.OperationResult{OK: true, Message: "platform components synchronized", Fields: []charmui.Field{
				{Label: "bundle", Value: result.Before + " → " + result.After}, {Label: "paths", Value: fmt.Sprintf("%d", len(result.Paths))},
			}})
			return nil
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm without a terminal prompt")
	return cmd
}

// Keep this import boundary explicit: describe gitops uses the same repository
// target resolver as the rest of homelabctl, rather than inventing CLI-local
// configuration discovery.
var _ = bootstrap.Config{}
