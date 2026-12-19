package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
	"github.com/sphr2k/platform/projects/homelabctl/internal/visibility"
)

func newObserveCommand(state *commandState) *cobra.Command {
	observe := &cobra.Command{Use: "observe", Short: "Start bounded live observability sessions"}
	var port int
	var duration time.Duration
	var actor string
	l7 := &cobra.Command{
		Use:     "l7 NAMESPACE/WORKLOAD",
		Short:   "Temporarily add HTTP visibility to one managed TCP policy port",
		Args:    cobra.ExactArgs(1),
		Example: "homelabctl observe l7 media/sonarr --port 8088 --duration 15m",
		RunE: func(cmd *cobra.Command, args []string) error {
			if port < 1 || port > 65535 {
				return fmt.Errorf("--port must be between 1 and 65535")
			}
			if duration <= 0 || duration > time.Hour {
				return fmt.Errorf("--duration must be positive and at most 1h")
			}
			target, err := visibility.ParseTarget(args[0])
			if err != nil {
				return err
			}
			client, err := kube.NewFromKubeconfig(state.kubeconfig)
			if err != nil {
				return err
			}
			adapter := &visibility.KubernetesRuntime{Client: client, Kubeconfig: state.kubeconfig, Actor: actor}
			manager := visibility.Manager{Runtime: adapter, Wait: 2 * time.Minute}

			startCtx, cancelStart := context.WithTimeout(cmd.Context(), state.timeout)
			session, err := manager.Start(startCtx, target, port, duration, actor)
			cancelStart()
			if err != nil {
				return err
			}
			if session.Noop {
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s:%d is already HTTP-observable; no live mutation was made.\n", target.Namespace+"/"+target.Workload, port)
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "L7 visibility active for %s/%s port %d until %s (Application %s).\n", target.Namespace, target.Workload, port, session.ExpiresAt.Format(time.RFC3339), session.Application)
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Ending the session restores Git state through Argo. Changing the Envoy redirect can briefly disrupt established TCP connections.")

			signalCtx, stopSignals := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stopSignals()
			timer := time.NewTimer(time.Until(session.ExpiresAt))
			select {
			case <-signalCtx.Done():
			case <-timer.C:
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}

			stopCtx, cancelStop := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancelStop()
			if err := manager.Stop(stopCtx, session); err != nil {
				return fmt.Errorf("visibility stop failed; autosync TTL recovery remains set until %s: %w", session.ExpiresAt.Format(time.RFC3339), err)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "L7 visibility ended; Argo restored the Git policy and Cilium realization completed.\n")
			return err
		},
	}
	l7.Flags().IntVar(&port, "port", 0, "Existing TCP port declared in the workload CiliumNetworkPolicy")
	l7.Flags().DurationVar(&duration, "duration", 15*time.Minute, "Maximum session duration (at most 1h; autosync TTL is the crash fallback)")
	l7.Flags().StringVar(&actor, "actor", visibility.EnvironmentActor(), "Audit actor stored on the Argo Application")
	observe.AddCommand(l7)
	return observe
}
