package observer

import (
	"context"
	"fmt"
	"time"

	"github.com/cosi-project/runtime/pkg/controller"
	"go.uber.org/zap"

	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

// An update normally converges within a few installer restarts.
const versionGrace = 10 * time.Minute

// AgentVersion warns while the agent stays on another version than the operator.
// Both come from one release and are rolled out together, so a lasting
// difference means that the update was rejected, crashed or never ran.
type AgentVersion struct {
	Node    string
	Want    string
	Observe func(context.Context) (protocol.Status, error)
	Warn    func(message string)
}

func (*AgentVersion) Name() string                 { return "AgentVersion" }
func (*AgentVersion) Inputs() []controller.Input   { return nil }
func (*AgentVersion) Outputs() []controller.Output { return nil }

func (c *AgentVersion) Run(ctx context.Context, _ controller.Runtime, log *zap.Logger) error {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	converged := time.Now()
	last := ""
	for {
		got := "unknown"
		if host, err := c.Observe(ctx); err != nil {
			got = "unreachable"
		} else if host.Version != "" {
			got = host.Version
		}
		if ctx.Err() != nil {
			return nil
		}
		if got != last {
			log.Info("agent version", zap.String("node", c.Node), zap.String("version", got), zap.String("want", c.Want))
			last = got
		}
		if got == c.Want {
			converged = time.Now()
		} else if time.Since(converged) >= versionGrace {
			message := fmt.Sprintf("platform-agent on node %s is %s, want %s", c.Node, got, c.Want)
			log.Warn(message)
			c.Warn(message)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}
