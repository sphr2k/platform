package policy

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/cosi-project/runtime/pkg/controller"
	"github.com/cosi-project/runtime/pkg/safe"
	"github.com/cosi-project/runtime/pkg/state"
	"go.uber.org/zap"

	api "github.com/sphr2k/platform/projects/platform/api/v1alpha1"
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
	"github.com/sphr2k/platform/projects/platform/internal/operator/resources"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

// AuditSync hands the policy to the agent of this node.
type AuditSync struct {
	Node    string
	Observe func(context.Context) (protocol.Status, error)
	Cache   func(context.Context, imageguard.Snapshot) (protocol.Status, error)

	// logged outlives Run, so a controller restart does not repeat it.
	logged protocol.Status
}

func (*AuditSync) Name() string { return "ImageGuardAuditSync" }
func (*AuditSync) Inputs() []controller.Input {
	return []controller.Input{
		{Namespace: "operator", Type: resources.BootType, Kind: controller.InputWeak},
		{Namespace: "operator", Type: resources.PolicyType, Kind: controller.InputWeak},
	}
}
func (*AuditSync) Outputs() []controller.Output { return nil }
func (c *AuditSync) Run(ctx context.Context, rt controller.Runtime, log *zap.Logger) error {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	var last imageguard.Revision
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		case <-rt.EventCh():
		}
		rev, err := c.sync(ctx, rt, log)
		if state.IsNotFoundError(err) {
			continue
		}
		if err != nil {
			return err
		}
		if rev != last && rev.Digest != "" {
			log.Info("agent cached audit policy", zap.String("digest", rev.Digest), zap.Int64("generation", rev.Generation))
		}
		last = rev
		rt.ResetRestartBackoff()
	}
}
func (c *AuditSync) sync(ctx context.Context, rt controller.Reader, log *zap.Logger) (imageguard.Revision, error) {
	var empty imageguard.Revision
	boot, err := safe.ReaderGet[*resources.Boot](ctx, rt, resources.NewBoot(c.Node).Metadata())
	if err != nil {
		return empty, err
	}
	if !boot.TypedSpec().Confirmed {
		return empty, nil
	}
	p, err := safe.ReaderGet[*resources.Policy](ctx, rt, resources.NewPolicy(Images).Metadata())
	if err != nil {
		return empty, err
	}
	spec := p.TypedSpec()
	if spec.Problem != "" || spec.Digest == "" {
		return empty, nil
	}
	var desired api.ImageGuardPolicySpec
	if err := json.Unmarshal([]byte(spec.Document), &desired); err != nil {
		return empty, err
	}
	s, err := imageguard.New(desired.Policy(), spec.Generation)
	if err != nil {
		return empty, err
	}
	host, err := c.Observe(ctx)
	if err != nil {
		return empty, err
	}
	if host.BootID.String() != boot.TypedSpec().BootID {
		return empty, errors.New("agent boot changed")
	}
	c.observed(host, log)
	if host.Cached != s.Revision {
		ack, err := c.Cache(ctx, s)
		if err != nil {
			return empty, err
		}
		if ack.BootID != host.BootID || ack.Cached != s.Revision {
			return empty, errors.New("agent did not confirm policy revision")
		}
	}
	return s.Revision, nil
}

// observed logs the agent state when it differs from the last logged one.
func (c *AuditSync) observed(host protocol.Status, log *zap.Logger) {
	// The agent version is not logged. The boot ID is never empty, so the first
	// observation always differs from the zero value.
	host.Version = ""
	if host == c.logged {
		return
	}
	c.logged = host
	log.Info("imageguard observation", zap.String("node", c.Node), zap.String("mode", host.Mode), zap.Bool("connected", host.Connected), zap.Int64("generation", host.Cached.Generation), zap.String("digest", host.Cached.Digest), zap.String("failure", host.Failure))
}
