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

	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
	"github.com/sphr2k/platform/projects/platform/internal/operator/resources"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

type AuditSync struct{ Node string }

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
		if rev != last && rev.UID != "" {
			log.Info("agent cached audit policy", zap.String("digest", rev.Digest), zap.Int64("generation", rev.Generation))
		}
		last = rev
		rt.ResetRestartBackoff()
	}
}
func (c *AuditSync) sync(ctx context.Context, rt controller.Runtime, log *zap.Logger) (imageguard.Revision, error) {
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
	if spec.Problem != "" || spec.UID == "" {
		return empty, nil
	}
	s := imageguard.Snapshot{Revision: imageguard.Revision{UID: spec.UID, Generation: spec.Generation, Digest: spec.Digest}}
	if err := json.Unmarshal([]byte(spec.Document), &s.Spec); err != nil {
		return empty, err
	}
	host, err := protocol.Observe(ctx, protocol.Socket)
	if err != nil {
		return empty, err
	}
	if host.BootID.String() != boot.TypedSpec().BootID {
		return empty, errors.New("agent boot changed")
	}
	log.Info("imageguard observation", zap.String("node", c.Node), zap.String("mode", host.Mode), zap.Bool("connected", host.Connected), zap.Int64("generation", host.Cached.Generation), zap.String("digest", host.Cached.Digest), zap.String("failure", host.Failure))
	if host.Cached != s.Revision {
		ack, err := protocol.CachePolicy(ctx, s)
		if err != nil {
			return empty, err
		}
		if ack.BootID != host.BootID || ack.Cached != s.Revision {
			return empty, errors.New("agent did not confirm policy revision")
		}
	}
	return s.Revision, nil
}
