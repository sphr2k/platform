// Package cli parses the supported homelabctl command surface. The surface is
// intentionally small and fixed by openspec change unify-bootstrap-tooling:
//
//	homelabctl cluster bootstrap [--from-phase P] [--to-phase P] [flags]
//	homelabctl node apply NAME [--yes] [flags]
//	homelabctl node create NAME [flags]
//	homelabctl node status [NAME] [--output human|json] [flags]
//
// Everything else — including the retired plan/deploy/adopt/verify operations
// and any external join-file input — is rejected at parse time.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sphr2k/platform/projects/homelabctl/internal/cluster"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

// Kind identifies a supported command.
type Kind int

const (
	KindClusterBootstrap Kind = iota
	KindNodeApply
	KindNodeCreate
	KindNodeReplace
	KindNodeStatus
)

// Output formats accepted by read-only commands.
const (
	OutputHuman = "human"
	OutputJSON  = "json"
)

// Options is the parsed, validated invocation of one command.
type Options struct {
	Recover  bool
	Enroll   bool
	Kind     Kind
	NodeName string

	// RequireConfirmation is true for destructive commands unless --yes was
	// given. Execution must confirm interactively when this is set.
	RequireConfirmation bool

	// Output selects the status output format.
	Output string

	// Phases is the validated inclusive bootstrap phase range.
	Phases []cluster.Phase

	Kubeconfig   string
	PlatformFile string
	RepoRoot     string
	Timeout      time.Duration
}

// UsageError marks malformed invocations. It maps to exit code 2.
type UsageError struct{ Message string }

func (e *UsageError) Error() string { return e.Message }

const usageText = `usage:
  homelabctl cluster bootstrap [--from-phase P] [--to-phase P] [flags]
  homelabctl node apply NAME [--yes] [flags]
  homelabctl node create NAME [flags]
  homelabctl node status [NAME] [--output human|json] [flags]

flags:
  --kubeconfig PATH     kubeconfig (default: current kubecontext)
  --platform-file PATH  platform configuration (default platform.yaml)
  --repo-root DIR       repository root (default .)
  --timeout DURATION    overall command timeout (default 10m)
`

// Usage returns the supported command surface.
func Usage() string { return usageText }

// Parse validates args against the supported command surface.
func Parse(args []string) (Options, error) {
	flagArgs, positionals := splitInterspersed(args, map[string]bool{"yes": true, "h": true, "help": true})
	if len(positionals) == 0 {
		return Options{}, &UsageError{Message: usageText}
	}
	rest := append(append([]string{}, positionals[1:]...), flagArgs...)
	switch positionals[0] {
	case "cluster":
		return parseCluster(rest)
	case "node":
		return parseNode(rest)
	case "-h", "--help", "help":
		return Options{}, &UsageError{Message: usageText}
	default:
		return Options{}, &UsageError{Message: fmt.Sprintf("unsupported command %q\n\n%s", positionals[0], usageText)}
	}
}

func parseCluster(args []string) (Options, error) {
	if len(args) == 0 || args[0] != "bootstrap" {
		got := ""
		if len(args) > 0 {
			got = fmt.Sprintf(" %q", args[0])
		}
		return Options{}, &UsageError{Message: fmt.Sprintf("unsupported cluster command%s; only \"cluster bootstrap\" exists\n\n%s", got, usageText)}
	}
	opts := Options{Kind: KindClusterBootstrap}
	var fromPhase, toPhase string
	flags := newFlagSet("cluster bootstrap")
	flags.StringVar(&fromPhase, "from-phase", "", "first bootstrap phase to run ("+cluster.PhaseNames()+")")
	flags.StringVar(&toPhase, "to-phase", "", "last bootstrap phase to run")
	bindCommon(flags, &opts)
	flagArgs, positionals := splitInterspersed(args[1:], nil)
	if err := flags.Parse(flagArgs); err != nil {
		return Options{}, flagError(err)
	}
	if len(positionals) != 0 {
		return Options{}, &UsageError{Message: fmt.Sprintf("unexpected arguments: %v", positionals)}
	}
	phases, err := cluster.PhaseRange(fromPhase, toPhase)
	if err != nil {
		return Options{}, &UsageError{Message: err.Error()}
	}
	opts.Phases = phases
	return finishCommon(&opts)
}

func parseNode(args []string) (Options, error) {
	if len(args) == 0 {
		return Options{}, &UsageError{Message: "missing node operation (apply|create|status)\n\n" + usageText}
	}
	opts := Options{Output: OutputHuman}
	var flags *flag.FlagSet
	var yes bool
	switch args[0] {
	case "apply":
		opts.Kind = KindNodeApply
		flags = newFlagSet("node apply")
		flags.BoolVar(&yes, "yes", false, "skip confirmation when apply must replace")
	case "create":
		opts.Kind = KindNodeCreate
		flags = newFlagSet("node create")
	case "status":
		opts.Kind = KindNodeStatus
		flags = newFlagSet("node status")
		flags.StringVar(&opts.Output, "output", OutputHuman, "output format (human|json)")
	case "replace", "plan", "deploy", "adopt", "verify":
		return Options{}, &UsageError{Message: fmt.Sprintf("node %q was retired; use node apply\n\n%s", args[0], usageText)}
	default:
		if strings.HasPrefix(args[0], "-") {
			return Options{}, &UsageError{Message: "missing node operation (apply|create|status)\n\n" + usageText}
		}
		return Options{}, &UsageError{Message: fmt.Sprintf("unsupported node operation %q\n\n%s", args[0], usageText)}
	}
	bindCommon(flags, &opts)
	flagArgs, positionals := splitInterspersed(args[1:], map[string]bool{"yes": true})
	if err := flags.Parse(flagArgs); err != nil {
		return Options{}, flagError(err)
	}
	if opts.Kind == KindNodeApply {
		opts.RequireConfirmation = !yes
	}
	if opts.Kind == KindNodeStatus {
		if len(positionals) > 1 {
			return Options{}, &UsageError{Message: "node status accepts at most one node name"}
		}
		if len(positionals) == 1 {
			opts.NodeName = positionals[0]
		}
	} else if len(positionals) != 1 {
		return Options{}, &UsageError{Message: fmt.Sprintf("node %s requires exactly one node name argument", args[0])}
	} else {
		opts.NodeName = positionals[0]
	}
	if opts.Kind == KindNodeStatus && opts.Output != OutputHuman && opts.Output != OutputJSON {
		return Options{}, &UsageError{Message: fmt.Sprintf("--output must be %s or %s", OutputHuman, OutputJSON)}
	}
	return finishCommon(&opts)
}

// splitInterspersed separates positional arguments from flags regardless of
// order, because the standard flag package stops at the first positional and
// operators expect `node replace NAME --yes` to work. boolFlags lists flags
// that take no value; every other flag consumes the next token unless it is
// given in --flag=value form.
func splitInterspersed(args []string, boolFlags map[string]bool) (flagArgs, positionals []string) {
	for i := 0; i < len(args); i++ {
		token := args[i]
		if !strings.HasPrefix(token, "-") || token == "-" {
			positionals = append(positionals, token)
			continue
		}
		flagArgs = append(flagArgs, token)
		name := strings.TrimLeft(token, "-")
		if eq := strings.Index(name, "="); eq >= 0 {
			name = name[:eq]
		}
		if !boolFlags[name] && !strings.Contains(token, "=") && i+1 < len(args) {
			i++
			flagArgs = append(flagArgs, args[i])
		}
	}
	return flagArgs, positionals
}

func newFlagSet(name string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard) // usage text is owned by UsageError
	return flags
}

// flagError maps flag package failures onto the usage-error convention so
// unknown flags and -h behave like every other malformed invocation.
func flagError(err error) error {
	if errors.Is(err, flag.ErrHelp) {
		return &UsageError{Message: usageText}
	}
	return &UsageError{Message: err.Error()}
}

func bindCommon(flags *flag.FlagSet, opts *Options) {
	flags.StringVar(&opts.Kubeconfig, "kubeconfig", "", "kubeconfig for the target hosted cluster")
	flags.StringVar(&opts.PlatformFile, "platform-file", "platform.yaml", "platform configuration")
	flags.StringVar(&opts.RepoRoot, "repo-root", ".", "repository root")
	flags.DurationVar(&opts.Timeout, "timeout", 10*time.Minute, "overall command timeout")
}

func finishCommon(opts *Options) (Options, error) {
	if opts.Timeout <= 0 {
		return Options{}, &UsageError{Message: "--timeout must be positive"}
	}
	return *opts, nil
}

// ValidateNodeGuard enforces lifecycle and mutation guards after the node
// declaration is loaded and before any provider or Kubernetes mutation.
func (o Options) ValidateNodeGuard(node config.Node) error {
	switch o.Kind {
	case KindNodeApply:
		// Existing PET hosts may be reconciled; provisioning guards remain in node.Creator.
	case KindNodeCreate:
		if node.Lifecycle == config.LifecyclePet {
			return fmt.Errorf("node %q is declared pet; pet nodes cannot be created", node.Name)
		}
	case KindNodeReplace:
		if node.Lifecycle == config.LifecyclePet {
			return fmt.Errorf("node %q is declared pet; apply is refused before any mutation", node.Name)
		}
	case KindNodeStatus:
		// strictly read-only, valid for every lifecycle
	}
	return nil
}

// ExitCode maps an error to the process exit code convention: usage errors
// exit 2, everything else exits 1.
func ExitCode(err error) int {
	var usage *UsageError
	if errors.As(err, &usage) {
		return 2
	}
	return 1
}
