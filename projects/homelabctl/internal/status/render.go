package status

import (
	"context"
	"fmt"
	"io"
	"strings"

	charmrender "github.com/sphr2k/charmcli/render"
	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
	corev1 "k8s.io/api/core/v1"
)

const defaultHumanWidth = 80

type statusRow struct {
	state string
	check string
	view  view
}

type collectState struct {
	report     *Report
	node       config.Node
	provider   backend.State
	providerOK bool
	kubeInfo   kube.NodeInfo
	kubeOK     bool
	pods       []corev1.Pod
}

type collectStep struct {
	title string
	run   func(context.Context, *collectState)
	row   func(*Report) statusRow
}

func (c *Checker) steps() []collectStep {
	return []collectStep{
		{
			title: "Server",
			run: func(ctx context.Context, st *collectState) {
				st.provider, st.providerOK = c.collectProvider(ctx, st.node, st.report)
				c.collectSSH(ctx, st.node, st.provider, st.providerOK, st.report)
			},
			row: func(r *Report) statusRow {
				return statusRow{combinedState(r.Provider.State, r.SSH.State), "Server", formatServer(r.Provider, r.SSH)}
			},
		},
		{
			title: "Host",
			run: func(ctx context.Context, st *collectState) {
				c.collectHost(ctx, st.node, st.provider, st.report)
			},
			row: func(r *Report) statusRow {
				return statusRow{r.Host.State, "Host", formatHost(r.Host)}
			},
		},
		{
			title: "Kubernetes",
			run: func(ctx context.Context, st *collectState) {
				st.kubeInfo, st.kubeOK = c.collectKubernetes(ctx, st.node, st.report)
			},
			row: func(r *Report) statusRow {
				return statusRow{r.Kubernetes.State, "Kubernetes", formatKubernetes(r.Kubernetes)}
			},
		},
		{
			title: "Labels",
			run: func(ctx context.Context, st *collectState) {
				c.collectLabels(st.node, st.kubeInfo, st.kubeOK, st.report)
			},
			row: func(r *Report) statusRow {
				return statusRow{r.Labels.State, "Labels", formatLabels(r.Labels)}
			},
		},
		{
			title: "Workloads",
			run: func(ctx context.Context, st *collectState) {
				st.pods = c.collectWorkloads(ctx, st.node, st.kubeOK, st.report)
			},
			row: func(r *Report) statusRow {
				return statusRow{r.Workloads.State, "Workloads", formatWorkloads(r.Workloads)}
			},
		},
		{
			title: "Cilium",
			run: func(ctx context.Context, st *collectState) {
				c.collectCilium(ctx, st.node, st.kubeInfo, st.kubeOK, st.pods, st.report)
			},
			row: func(r *Report) statusRow {
				return statusRow{r.Cilium.State, "Cilium", formatReady(r.Cilium)}
			},
		},
	}
}

func (c *Checker) newReport(node config.Node) *Report {
	return &Report{
		SchemaVersion: SchemaVersion,
		Name:          node.Name,
		Declaration:   Layer{State: StateOK, Data: declarationFrom(node, c.ExpectedKubelet)},
	}
}

func (r *Report) rows() []statusRow {
	return []statusRow{
		{combinedState(r.Provider.State, r.SSH.State), "Server", formatServer(r.Provider, r.SSH)},
		{r.Host.State, "Host", formatHost(r.Host)},
		{r.Kubernetes.State, "Kubernetes", formatKubernetes(r.Kubernetes)},
		{r.Labels.State, "Labels", formatLabels(r.Labels)},
		{r.Workloads.State, "Workloads", formatWorkloads(r.Workloads)},
		{r.Cilium.State, "Cilium", formatReady(r.Cilium)},
	}
}

// PrintHuman writes the canonical charmcli static detail view.
func (r *Report) PrintHuman(w io.Writer) {
	r.PrintHumanWidth(w, defaultHumanWidth)
}

// PrintHumanWidth renders the report using charmcli's responsive resource,
// section and detail primitives. A non-positive width uses a conservative
// redirected-output width.
func (r *Report) PrintHumanWidth(w io.Writer, width int) {
	if width <= 0 {
		width = defaultHumanWidth
	}
	renderer := charmrender.New(w)
	r.printHeader(w, renderer, width)
	for i, row := range r.rows() {
		if i > 0 {
			fmt.Fprintln(w)
		}
		renderStatusSection(w, renderer, width, row)
	}
}

// PrintLive keeps the domain collector deterministic and free of its own
// spinner/palette. CLI callers that want transient activity wrap collection in
// charmcli/ui.Activity; this method emits each completed section as it becomes
// available.
func (c *Checker) PrintLive(ctx context.Context, node config.Node, w io.Writer) *Report {
	st := &collectState{report: c.newReport(node), node: node}
	renderer := charmrender.New(w)
	width := defaultHumanWidth
	st.report.printHeader(w, renderer, width)
	for i, step := range c.steps() {
		step.run(ctx, st)
		if i > 0 {
			fmt.Fprintln(w)
		}
		renderStatusSection(w, renderer, width, step.row(st.report))
	}
	return st.report
}

func (r *Report) printHeader(w io.Writer, renderer charmrender.Renderer, width int) {
	decl, _ := r.Declaration.Data.(declarationData)
	meta := make([]string, 0, 4)
	if value := strings.TrimSpace(string(decl.Provider)); value != "" {
		meta = append(meta, value)
	}
	if value := strings.TrimSpace(string(decl.Lifecycle)); value != "" {
		meta = append(meta, value)
	}
	if data, ok := r.Kubernetes.Data.(kubernetesData); ok {
		if value := strings.TrimSpace(data.Age); value != "" {
			meta = append(meta, value)
		}
	}
	status, tone := reportStatus(r)
	for _, line := range renderer.ResourceHeaderLines(charmrender.ResourceHeader{
		Name:   r.Name,
		Status: charmrender.Cell{Text: status, Tone: tone},
		Meta:   meta,
	}, width) {
		fmt.Fprintln(w, line)
	}
}

func renderStatusSection(w io.Writer, renderer charmrender.Renderer, width int, row statusRow) {
	for _, line := range renderer.SectionLines(row.check, width) {
		fmt.Fprintln(w, line)
	}

	details := rowDetails(row)
	for _, line := range renderer.DetailGridForWidth(details, width) {
		fmt.Fprintln(w, line)
	}
	for _, note := range row.view.notes {
		if note == "" {
			continue
		}
		fmt.Fprintln(w, renderNote(renderer, row.state, note))
	}
}

func rowDetails(row statusRow) []charmrender.Detail {
	cols := row.view.allCols()
	details := make([]charmrender.Detail, 0, len(cols)+1)
	if row.state != "" && row.state != StateOK && !hasDetailKey(cols, "state") {
		details = append(details, charmrender.Detail{Key: "state", Value: row.state, Tone: stateTone(row.state)})
	}
	for _, column := range cols {
		detail := charmrender.Detail{Key: column.header, Value: column.value, Tone: valueTone(column.value)}
		if column.from != "" && column.to != "" {
			detail.Value = ""
			detail.From = column.from
			detail.To = column.to
			detail.Tone = charmrender.ToneWarning
		}
		details = append(details, detail)
	}
	return details
}

func hasDetailKey(cols []tableCol, key string) bool {
	for _, column := range cols {
		if strings.EqualFold(column.header, key) {
			return true
		}
	}
	return false
}

func reportStatus(report *Report) (string, charmrender.Tone) {
	warning := false
	for _, row := range report.rows() {
		switch row.state {
		case StateFailed, StateUnavailable:
			return "ERROR", charmrender.ToneError
		case StateDrift:
			warning = true
		}
	}
	if warning {
		return "WARNING", charmrender.ToneWarning
	}
	return "READY", charmrender.ToneSuccess
}

func stateTone(state string) charmrender.Tone {
	switch strings.ToLower(state) {
	case StateOK:
		return charmrender.ToneSuccess
	case StateDrift:
		return charmrender.ToneWarning
	case StateFailed, StateUnavailable:
		return charmrender.ToneError
	case StateSkipped:
		return charmrender.ToneMuted
	default:
		return charmrender.TonePlain
	}
}

func valueTone(value string) charmrender.Tone {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "ready", "reachable", "running", "ok", "done", "true":
		return charmrender.ToneSuccess
	case "drift", "warning", "cordoned", "required", "blocked", "not ready":
		return charmrender.ToneWarning
	case "failed", "error", "unavailable", "false", "missing":
		return charmrender.ToneError
	case "skipped", "none":
		return charmrender.ToneMuted
	default:
		return charmrender.TonePlain
	}
}

func renderNote(renderer charmrender.Renderer, state, note string) string {
	switch stateTone(state) {
	case charmrender.ToneError:
		return renderer.Error("✕ " + note)
	case charmrender.ToneWarning:
		return renderer.Warning("! " + note)
	default:
		return renderer.Muted(note)
	}
}
