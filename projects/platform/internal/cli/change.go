package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/sphr2k/charmcli"
	"github.com/sphr2k/charmcli/operation"
	"github.com/sphr2k/charmcli/output"
	"github.com/sphr2k/charmcli/render"
	"github.com/sphr2k/charmcli/ui"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
)

func (c *command) plan(kind resource.Kind) *cobra.Command {
	info := kind.Info()
	format := output.NewSelector(output.Human, output.Human, output.JSON, output.YAML)
	cmd := object(kind, "Compare "+subject(info)+" with the desired state", func(ctx context.Context, names []string) error {
		selected, err := format.Format()
		if err != nil {
			return err
		}
		plans, release, err := c.prepare(ctx, kind, names)
		defer release()
		if err != nil {
			return err
		}
		err = write(c.runtime.Streams.Out, selected, plans, output.Renderers[any]{Human: func(w io.Writer, _ any) error {
			printPlans(w, info, plans)
			return nil
		}})
		if err != nil {
			return err
		}
		if err := blocked(plans); err != nil {
			return err
		}
		if selected != output.Human {
			return nil
		}
		return c.review(ctx, plans)
	})
	if info.PlanFlags != nil {
		info.PlanFlags(cmd.Flags())
	}
	format.AddFlags(cmd)
	return cmd
}

func (c *command) apply(kind resource.Kind) *cobra.Command {
	info := kind.Info()
	format := output.NewSelector(output.Human, output.Human, output.JSON, output.YAML)
	var yes bool
	cmd := object(kind, "Converge "+subject(info), func(ctx context.Context, names []string) error {
		selected, err := format.Format()
		if err != nil {
			return err
		}
		plans, release, err := c.prepare(ctx, kind, names)
		defer release()
		if err != nil {
			return err
		}
		printPlans(c.runtime.Streams.Err, info, plans)
		if err := blocked(plans); err != nil {
			return err
		}
		merged := merge(plans)
		if !merged.Empty() {
			if err := needs(plans); err != nil {
				return charmcli.Usage(err)
			}
			if !yes {
				if err := c.review(ctx, plans); err != nil {
					return err
				}
			}
			confirmed, err := operation.ConfirmApply(ctx, c.runtime, merged, operation.ConfirmOptions{
				Title: question(info, plans), Description: "Runs exactly the steps of this plan.", Bypass: yes,
			})
			if errors.Is(err, ui.ErrNonInteractive) {
				return charmcli.Usage(errors.New("apply asks before it changes anything: use a terminal or pass --yes"))
			}
			if err != nil {
				return err
			}
			if !confirmed {
				return charmcli.Exit(1)
			}
		}
		for _, plan := range plans {
			if err := c.run(ctx, info, plan); err != nil {
				return err
			}
		}
		return write(c.runtime.Streams.Out, selected, plans, output.Renderers[any]{Human: func(w io.Writer, _ any) error {
			printResult(w, info, plans)
			return nil
		}})
	})
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Apply without asking")
	if info.PlanFlags != nil {
		info.PlanFlags(cmd.Flags())
	}
	format.AddFlags(cmd)
	return cmd
}

func subject(info resource.Info) string {
	if info.Single {
		return "the " + info.Name
	}
	return info.Plural
}

// prepare plans the objects. Plans keep connections open for their steps, so
// the time limit covers the reading only.
func (c *command) prepare(ctx context.Context, kind resource.Kind, names []string) ([]*resource.Plan, func(), error) {
	planning, cancel := context.WithCancelCause(ctx)
	limit := fmt.Errorf("planning took longer than %s", c.timeout)
	timer := time.AfterFunc(c.timeout, func() { cancel(limit) })
	plans, err := read(ctx, c, "Plan "+subject(kind.Info()), func(context.Context) ([]*resource.Plan, error) { return kind.Plan(planning, names) })
	timer.Stop()
	if cause := context.Cause(planning); err != nil && errors.Is(cause, limit) {
		err = limit
	}
	return plans, func() {
		for _, plan := range plans {
			if plan.Close != nil {
				_ = plan.Close()
			}
		}
		cancel(nil)
	}, err
}

// run performs the steps of one plan in order and stops at the first failure.
func (c *command) run(ctx context.Context, info resource.Info, plan *resource.Plan) error {
	if len(plan.Steps) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	workflow := ui.Workflow{Title: "Apply " + title(info, plan)}
	id := func(i int) string { return fmt.Sprintf("step-%d", i) }
	for i, step := range plan.Steps {
		workflow.Steps = append(workflow.Steps, ui.WorkflowStep{ID: id(i), Label: step.Name})
	}
	return workflow.Run(ctx, c.runtime, func(ctx context.Context, progress ui.Progress) error {
		for i, step := range plan.Steps {
			progress.Start(id(i))
			err := step.Run(ctx)
			var skipped resource.Skipped
			switch {
			case errors.As(err, &skipped):
				progress.Skip(id(i), ui.Field{Label: "reason", Value: skipped.Error()})
			case err != nil:
				progress.Fail(id(i), err)
				return fmt.Errorf("%s: %w", step.Name, err)
			default:
				progress.Succeed(id(i))
			}
		}
		return nil
	})
}

func title(info resource.Info, plan *resource.Plan) string {
	if plan.Name == info.Plural {
		return plan.Name
	}
	return info.Name + " " + plan.Name
}

func question(info resource.Info, plans []*resource.Plan) string {
	var changed []string
	for _, plan := range plans {
		if len(plan.Changes) > 0 {
			changed = append(changed, title(info, plan))
		}
	}
	return "Apply to " + strings.Join(changed, ", ") + "?"
}

func operationPlan(plan *resource.Plan) operation.Plan {
	var result operation.Plan
	for _, change := range plan.Changes {
		result.Changes = append(result.Changes, operation.Change{Resource: change.Target, Action: change.Action, Details: change.Details})
	}
	for _, risk := range plan.Risks {
		result.Risks = append(result.Risks, operation.Risk{Level: operation.RiskWarning, Message: risk})
	}
	return result
}

func merge(plans []*resource.Plan) operation.Plan {
	var merged operation.Plan
	for _, plan := range plans {
		merged.Changes = append(merged.Changes, operationPlan(plan).Changes...)
	}
	return merged
}

func printPlans(w io.Writer, info resource.Info, plans []*resource.Plan) {
	renderer := render.New(w)
	for i, plan := range plans {
		if i > 0 {
			fmt.Fprintln(w)
		}
		options := operation.RenderOptions{Title: "Plan " + title(info, plan)}
		width := 0
		for _, field := range plan.Context {
			width = max(width, len(field.Name))
		}
		for _, field := range plan.Context {
			options.Context = append(options.Context, ui.Field{Label: fmt.Sprintf("%-*s", width, field.Name), Value: field.Value.Text})
		}
		operation.PrintPlan(w, renderer, operationPlan(plan), options)
		notes := plan.Notes
		if len(plan.Needs) > 0 {
			notes = append(slices.Clone(notes), "apply needs "+strings.Join(plan.Needs, ", ")+" from `fnox exec`")
		}
		if len(notes) > 0 {
			ui.PrintSection(w, renderer, ui.Section{Title: "Notes"})
		}
		for _, note := range notes {
			ui.PrintStatusLine(w, renderer, ui.StatusLine{Level: ui.EventInfo, Label: note})
		}
		if plan.Blocked != "" {
			ui.PrintRisks(w, renderer, []ui.Risk{{Level: ui.RiskBlocking, Message: plan.Blocked}})
		}
	}
}

func printResult(w io.Writer, info resource.Info, plans []*resource.Plan) {
	renderer := render.New(w)
	for _, plan := range plans {
		result := ui.OperationResult{OK: true, Message: title(info, plan) + " is up to date"}
		if len(plan.Changes) > 0 {
			result.Message = fmt.Sprintf("%s: %d changed", title(info, plan), len(plan.Changes))
		}
		if plan.Result != nil {
			for _, field := range plan.Result() {
				result.Fields = append(result.Fields, ui.Field{Label: field.Name, Value: field.Value.Text})
			}
		}
		ui.PrintOperationResult(w, renderer, result)
	}
}

// needs refuses an apply without the secret values that its steps write.
func needs(plans []*resource.Plan) error {
	var keys []string
	for _, plan := range plans {
		keys = append(keys, plan.Needs...)
	}
	if len(keys) == 0 {
		return nil
	}
	slices.Sort(keys)
	return fmt.Errorf("%s not set: run the command through `fnox exec -- platformctl …`", strings.Join(slices.Compact(keys), ", "))
}

func blocked(plans []*resource.Plan) error {
	for _, plan := range plans {
		if plan.Blocked != "" {
			return fmt.Errorf("%w: %s: %s", resource.ErrBlocked, plan.Name, plan.Blocked)
		}
	}
	return nil
}

// review offers the complete diff of plans that have one.
func (c *command) review(ctx context.Context, plans []*resource.Plan) error {
	if !c.runtime.Capabilities.Interactive {
		return nil
	}
	for _, plan := range plans {
		if plan.Workspace == "" || len(plan.Changes) == 0 {
			continue
		}
		open, err := ui.Confirm(ctx, c.runtime, ui.ConfirmOptions{
			Title: "Open the complete diff?", Description: "Closing the editor changes nothing.", Affirmative: "Open", Negative: "Skip",
		})
		if err != nil {
			return err
		}
		if open {
			if err := edit(ctx, c.runtime.Streams.Err, plan.Workspace); err != nil {
				return err
			}
		}
	}
	return nil
}

// edit shows a patch in $EDITOR, or the staged checkout in VS Code. Both are programs of the operator
// without a Go API. Git writes the patch, because go-git v5.19 only says that binary files differ.
func edit(ctx context.Context, stderr io.Writer, workspace string) error {
	arguments := []string{"code", "--wait", "--new-window", workspace}
	if editor := strings.Fields(os.Getenv("EDITOR")); len(editor) > 0 {
		directory, err := os.MkdirTemp("", "platformctl-review-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(directory)
		patch := filepath.Join(directory, "changes.diff")
		diff := exec.CommandContext(ctx, "git", "-C", workspace, "diff", "--cached", "--no-ext-diff", "--no-color", "--binary", "--output="+patch, "HEAD", "--")
		diff.Stderr = stderr
		if err := diff.Run(); err != nil {
			return fmt.Errorf("write the diff: %w", err)
		}
		arguments = append(editor, patch)
	}
	command := exec.CommandContext(ctx, arguments[0], arguments[1:]...)
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, stderr, stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("open the diff with %s: %w", arguments[0], err)
	}
	return nil
}

func viaJSON(value any) (any, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var generic any
	err = json.Unmarshal(data, &generic)
	return generic, err
}
