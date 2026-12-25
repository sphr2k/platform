package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
	"github.com/sphr2k/charmcli"
	"github.com/sphr2k/charmcli/output"
	"github.com/sphr2k/charmcli/render"
	"github.com/sphr2k/charmcli/ui"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
)

func (c *command) get(kind resource.Kind) *cobra.Command {
	info := kind.Info()
	format := output.NewSelector(output.Human, output.Human, output.Wide, output.JSON, output.YAML, output.Name)
	cmd := object(kind, info.Short, func(ctx context.Context, names []string) error {
		selected, err := format.Format()
		if err != nil {
			return err
		}
		if selected == output.Name {
			for _, name := range names {
				fmt.Fprintf(c.runtime.Streams.Out, "%s/%s\n", info.Name, name)
			}
			return nil
		}
		objects, err := read(ctx, c, "Read "+info.Plural, func(ctx context.Context) ([]resource.Object, error) { return kind.Get(ctx, names) })
		if err != nil {
			return err
		}
		table := func(columns []string) func(io.Writer, any) error {
			return func(w io.Writer, _ any) error { return c.table(w, columns, objects) }
		}
		return write(c.runtime.Streams.Out, selected, one(info, objects, false), output.Renderers[any]{
			Human: table(info.Columns), Wide: table(append(append([]string{}, info.Columns...), info.Wide...)),
		})
	})
	format.AddFlags(cmd)
	return cmd
}

func (c *command) describe(kind resource.Kind) *cobra.Command {
	info := kind.Info()
	format := output.NewSelector(output.Human, output.Human, output.JSON, output.YAML)
	cmd := object(kind, info.Short+" in detail", func(ctx context.Context, names []string) error {
		selected, err := format.Format()
		if err != nil {
			return err
		}
		objects, err := read(ctx, c, "Read "+info.Plural, func(ctx context.Context) ([]resource.Object, error) { return kind.Describe(ctx, names) })
		if err != nil {
			return err
		}
		return write(c.runtime.Streams.Out, selected, one(info, objects, len(names) == 1), output.Renderers[any]{Human: func(w io.Writer, _ any) error {
			for i, object := range objects {
				if i > 0 {
					fmt.Fprintln(w)
				}
				c.view(w, object.View())
			}
			return nil
		}})
	})
	format.AddFlags(cmd)
	return cmd
}

func (c *command) export(kind resource.Kind) *cobra.Command {
	info := kind.Info()
	format := output.NewSelector(output.Human, output.Human, output.JSON, output.YAML, output.Name)
	var to string
	cmd := &cobra.Command{Use: info.Artifact + " [" + info.Name + "...]", Short: info.ArtifactShort}
	if info.Single {
		cmd.Use, cmd.Args = info.Artifact, cobra.NoArgs
	}
	named(cmd, kind, func(ctx context.Context, names []string) error {
		selected, err := format.Format()
		if err != nil {
			return err
		}
		paths, err := read(ctx, c, "Export "+info.Artifact, func(ctx context.Context) ([]string, error) { return kind.Export(ctx, names, to) })
		if err != nil {
			return err
		}
		return write(c.runtime.Streams.Out, selected, map[string]any{"artifact": info.Artifact, "paths": paths}, output.Renderers[any]{
			Human: func(w io.Writer, _ any) error {
				result := ui.OperationResult{OK: true, Message: "exported " + info.Artifact}
				for _, path := range paths {
					result.Fields = append(result.Fields, ui.Field{Label: "path", Value: path})
				}
				ui.PrintOperationResult(w, render.New(w), result)
				return nil
			},
			Name: func(w io.Writer, _ any) error {
				for _, path := range paths {
					fmt.Fprintln(w, path)
				}
				return nil
			},
		})
	})
	cmd.Flags().StringVar(&to, "to", "", "Destination")
	if info.ExportFlags != nil {
		info.ExportFlags(cmd.Flags())
	}
	format.AddFlags(cmd)
	return cmd
}

// read runs work that changes nothing. A terminal shows a spinner meanwhile.
func read[T any](ctx context.Context, c *command, title string, run func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	if !c.runtime.Capabilities.Interactive {
		return run(ctx)
	}
	var result T
	err := ui.Activity(ctx, c.runtime, title, func(ctx context.Context) error {
		var err error
		result, err = run(ctx)
		return err
	})
	return result, err
}

// one unpacks the result when exactly one object was asked for.
func one(info resource.Info, objects []resource.Object, single bool) any {
	if (single || info.Single) && len(objects) == 1 {
		return objects[0]
	}
	return objects
}

func (c *command) table(w io.Writer, columns []string, objects []resource.Object) error {
	renderer := render.New(w)
	table := render.Table{Headers: append([]string{"NAME"}, columns...)}
	problems := map[string][]string{}
	var order []string
	for _, object := range objects {
		view := object.View()
		row := []render.Cell{render.Text(view.Name)}
		for i := range columns {
			value := resource.Text("–").As(resource.Quiet)
			if i < len(view.Summary) && view.Summary[i].Text != "" {
				value = view.Summary[i]
			}
			row = append(row, cell(value))
		}
		table.Rows = append(table.Rows, row)
		if view.Problem != "" {
			if problems[view.Problem] == nil {
				order = append(order, view.Problem)
			}
			problems[view.Problem] = append(problems[view.Problem], view.Name)
		}
	}
	if err := renderer.Table(w, table); err != nil {
		return err
	}
	stderr := c.runtime.Streams.Err
	if len(order) > 0 {
		fmt.Fprintln(stderr)
	}
	for _, problem := range order {
		names := problems[problem]
		label := strings.Join(names, ", ")
		if len(names) > 3 {
			label = fmt.Sprintf("%s and %d more", names[0], len(names)-1)
		}
		ui.PrintStatusLine(stderr, render.New(stderr), ui.StatusLine{Level: ui.EventWarning, Label: label, Value: problem})
	}
	return nil
}

// view renders the canonical charmcli detail view.
func (c *command) view(w io.Writer, view resource.View) {
	width := c.runtime.Capabilities.Width
	if width <= 0 {
		width = 100
	}
	renderer := render.New(w)
	lines := renderer.ResourceHeaderLines(render.ResourceHeader{Name: view.Name, Status: cell(view.Status), Meta: view.Meta}, width)
	if view.Problem != "" {
		lines = append(lines[:len(lines)-1], "  "+renderer.Warning("⚠ "+view.Problem), "")
	}
	for i, section := range view.Sections {
		if i > 0 {
			lines = append(lines, "")
		}
		lines = append(lines, renderer.SectionLines(section.Title, width)...)
		details := make([]render.Detail, 0, len(section.Fields))
		for _, field := range section.Fields {
			detail := render.Detail{Key: field.Name, Value: field.Value.Text, Tone: tone(field.Value.Tone)}
			if field.From != "" {
				detail.From, detail.To = field.From, field.Value.Text
			}
			details = append(details, detail)
		}
		lines = append(lines, renderer.DetailGridForWidth(details, width)...)
		for _, line := range lines {
			fmt.Fprintln(w, line)
		}
		lines = nil
		if len(section.Rows) > 0 {
			if len(section.Fields) > 0 {
				fmt.Fprintln(w)
			}
			table := render.Table{Headers: section.Columns}
			for _, row := range section.Rows {
				cells := make([]render.Cell, len(row))
				for i, value := range row {
					cells[i] = cell(value)
				}
				table.Rows = append(table.Rows, cells)
			}
			_ = renderer.Table(w, table)
		}
		for _, note := range section.Notes {
			fmt.Fprintln(w, renderer.Style(note.Text, tone(note.Tone)))
		}
	}
	for _, line := range lines {
		fmt.Fprintln(w, line)
	}
}

func cell(value resource.Value) render.Cell { return render.Styled(value.Text, tone(value.Tone)) }

func tone(tone resource.Tone) render.Tone {
	switch tone {
	case resource.Good:
		return render.ToneSuccess
	case resource.Attention:
		return render.ToneWarning
	case resource.Bad:
		return render.ToneError
	case resource.Quiet:
		return render.ToneMuted
	default:
		return render.TonePlain
	}
}

// write keeps the field names of YAML equal to those of JSON.
func write(w io.Writer, format output.Format, value any, renderers output.Renderers[any]) error {
	if format == output.YAML {
		generic, err := viaJSON(value)
		if err != nil {
			return charmcli.Failure(err)
		}
		value = generic
	}
	return output.Write(w, format, value, renderers)
}
