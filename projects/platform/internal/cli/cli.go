// Package cli is the command line of platformctl. It has one implementation
// for each verb, and it is the only package that talks to the terminal.
package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"
	"github.com/sphr2k/charmcli"
	"github.com/sphr2k/platform/projects/platform/internal/app"
	"github.com/sphr2k/platform/projects/platform/internal/cluster"
	"github.com/sphr2k/platform/projects/platform/internal/host"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
	"github.com/sphr2k/platform/projects/platform/internal/router"
	"golang.org/x/term"
)

type command struct {
	runtime *charmcli.Runtime
	timeout time.Duration
}

// Main runs the command line with the metadata of the release.
func Main(version, revision, date string) int {
	application := charmcli.New(charmcli.WithBuildInfo(charmcli.BuildInfo{Version: version, Commit: revision, Date: date}))
	return application.Run(context.Background(), os.Args[1:], charmcli.DefaultStreams(), func(runtime *charmcli.Runtime) *cobra.Command {
		source := &host.Source{}
		root := newRoot(runtime, host.NewKind(source), cluster.NewKind(source), app.NewKind(source), router.NewKind(source))
		flags := root.PersistentFlags()
		flags.StringVar(&source.Root, "repo-root", ".", "Homelab checkout")
		flags.StringVar(&source.File, "platform-file", "platform.yaml", "Inventory, relative to the checkout")
		flags.StringVar(&source.Kubeconfig, "kubeconfig", "", "Kubeconfig (default: the exported one of the inventory)")
		flags.StringVar(&source.KnownHosts, "known-hosts", "", "Verified SSH host keys (default: ~/.ssh/known_hosts)")
		return root
	})
}

func newRoot(runtime *charmcli.Runtime, kinds ...resource.Kind) *cobra.Command {
	c := &command{runtime: runtime}
	if !terminal(runtime.Streams.Out) {
		runtime.Capabilities.Interactive = false
	}
	root := &cobra.Command{
		Use:   "platformctl",
		Short: "Manage the hosts, the cluster, the apps and the router of the homelab",
		Example: `platformctl get hosts
platformctl describe host xps
platformctl plan host xps
platformctl apply apps
platformctl export kubeconfig`,
	}
	var plain bool
	root.PersistentFlags().DurationVar(&c.timeout, "timeout", 10*time.Minute, "Limit for reading and for applying, without the time of a question")
	root.PersistentFlags().BoolVar(&plain, "non-interactive", false, "Never ask and never animate")
	root.PersistentPreRunE = func(*cobra.Command, []string) error {
		if c.timeout <= 0 {
			return charmcli.Usage(errors.New("--timeout must be positive"))
		}
		if plain {
			runtime.Capabilities.Interactive = false
		}
		return nil
	}
	root.AddGroup(&cobra.Group{ID: "change", Title: "Change objects"}, &cobra.Group{ID: "read", Title: "Read and export"})
	for _, verb := range []struct {
		group, use, short string
		build             func(resource.Kind) *cobra.Command
	}{
		{"change", "plan", "Show what apply would change", c.plan},
		{"change", "apply", "Converge objects with the inventory and the checkout", c.apply},
		{"read", "get", "List objects with their state", c.get},
		{"read", "describe", "Show objects in detail", c.describe},
		{"read", "export", "Write local files", c.export},
	} {
		parent := &cobra.Command{Use: verb.use, Short: verb.short, GroupID: verb.group, Args: cobra.NoArgs}
		for _, kind := range kinds {
			if verb.use == "export" && kind.Info().Artifact == "" {
				continue
			}
			parent.AddCommand(verb.build(kind))
		}
		root.AddCommand(parent)
	}
	return root
}

func terminal(stream io.Writer) bool {
	file, ok := stream.(interface{ Fd() uintptr })
	return ok && term.IsTerminal(int(file.Fd()))
}

// object builds the command of one kind below a verb.
func object(kind resource.Kind, short string, run func(context.Context, []string) error) *cobra.Command {
	info := kind.Info()
	cmd := &cobra.Command{Use: info.Name + " [NAME...]", Aliases: []string{info.Plural}, Short: short}
	if info.Single {
		cmd.Use, cmd.Aliases, cmd.Args = info.Name, nil, cobra.NoArgs
	}
	return named(cmd, kind, run)
}

// named resolves the names of the arguments before the command runs.
func named(cmd *cobra.Command, kind resource.Kind, run func(context.Context, []string) error) *cobra.Command {
	info := kind.Info()
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		declared, err := kind.Names()
		if err != nil {
			return err
		}
		names, err := resource.Select(info, declared, args)
		if err != nil {
			return charmcli.Usage(err)
		}
		return run(cmd.Context(), names)
	}
	if !info.Single {
		cmd.ValidArgsFunction = func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			names, _ := kind.Names()
			return names, cobra.ShellCompDirectiveNoFileComp
		}
	}
	return cmd
}
