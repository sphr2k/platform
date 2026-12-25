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
	"time"

	"charm.land/fang/v2"
	"github.com/spf13/cobra"
	"github.com/sphr2k/charmcli"
	charmrender "github.com/sphr2k/charmcli/render"
	charmui "github.com/sphr2k/charmcli/ui"
	"github.com/sphr2k/platform/projects/platform/internal/gitops"
	"github.com/sphr2k/platform/projects/platform/internal/host"
	"golang.org/x/term"
)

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
	application := charmcli.New(
		charmcli.WithBuildInfo(charmcli.BuildInfo{Version: version, Commit: commit, Date: date}),
		charmcli.WithFangOptions(fang.WithErrorHandler(func(w io.Writer, _ fang.Styles, err error) {
			_, _ = fmt.Fprintln(w, err.Error())
		})),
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
		Use:   "platformctl",
		Short: "Manage the homelab platform",
		Example: strings.Join([]string{
			"platformctl homelab get nodes",
			"platformctl homelab plan node xps",
			"platformctl homelab plan gitops",
			"platformctl homelab apply gitops",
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

	root.AddCommand(newHomelabCommand(state), newObserveCommand(state),
		host.KubeconfigCommand(&state.repoRoot, &state.platformFile), host.Command(&state.repoRoot, &state.platformFile, &state.timeout))
	return root
}

func nativeGitOps(state *commandState, writer io.Writer, renderer charmrender.Renderer) (gitops.Operation, error) {
	root, err := filepath.Abs(state.repoRoot)
	if err != nil {
		return gitops.Operation{}, fmt.Errorf("resolve repository root: %w", err)
	}
	state.repoRoot = root
	inventory, err := state.inventory()
	if err != nil {
		return gitops.Operation{}, err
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
		GitOpsRevision:    inventory.Cluster.GitOps.Revision,
		KubernetesVersion: inventory.Platform.Kubernetes.Version,
		Renderer: gitops.Renderer{RepoRoot: state.repoRoot, Reporter: func(event gitops.RenderEvent) {
			if event.Section != lastSection {
				charmui.PrintSection(writer, renderer, charmui.Section{Title: event.Section})
				lastSection = event.Section
			}
			charmui.PrintStatusLine(writer, renderer, charmui.StatusLine{Level: renderEventLevel(event.Level), Label: event.Label, Value: event.Value})
		}},
	}, nil
}

// inventory reads platform.yaml. A relative path starts at the repository root.
func (state *commandState) inventory() (host.Inventory, error) {
	path := state.platformFile
	if !filepath.IsAbs(path) {
		path = filepath.Join(state.repoRoot, path)
	}
	return host.Load(path)
}

func printRenderSummary(writer io.Writer, renderer charmrender.Renderer, result gitops.RenderResult, details bool) {
	if len(result.Components) == 0 {
		return
	}
	groupsByWave := map[string][]charmui.DetailRow{}
	for _, component := range result.Components {
		wave := componentWave(component)
		name := component.Scope + "/" + component.Name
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
