package homelab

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
	charmrender "github.com/sphr2k/charmcli/render"
	charmui "github.com/sphr2k/charmcli/ui"
	gitopsdomain "github.com/sphr2k/platform/projects/platform/internal/gitops"
)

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
					charmui.Field{Label: "application refresh requested", Value: refreshTargetNames(argo.applications)},
				)
			}
			charmui.PrintOperationResult(state.runtime.Streams.Out, outRenderer, charmui.OperationResult{OK: true, Message: message, Fields: fields})
			return nil
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm without a terminal prompt")
	cmd.Flags().BoolVar(&details, "details", false, "Show rendered component phases")
	cmd.Flags().BoolVar(&refresh, "refresh", false, "Refresh affected Argo Applications")
	cmd.Flags().BoolVar(&allowMassDeletions, "allow-mass-deletions", false, "Override the GitOps render deletion limit for this invocation")
	return cmd
}
