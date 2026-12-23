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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"

	api "github.com/sphr2k/platform/projects/platform/api/v1alpha1"
	"github.com/sphr2k/platform/projects/platform/internal/operator/resources"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

// Report writes what this node observes into the status of both policies.
type Report struct {
	Node    string
	Version string
	Client  dynamic.Interface
	Observe func(context.Context) (protocol.Status, error)
}

func (*Report) Name() string { return "StatusReport" }
func (*Report) Inputs() []controller.Input {
	return []controller.Input{
		{Namespace: "operator", Type: resources.BootType, Kind: controller.InputWeak},
		{Namespace: "operator", Type: resources.PolicyType, Kind: controller.InputWeak},
	}
}
func (*Report) Outputs() []controller.Output { return nil }

func (c *Report) Run(ctx context.Context, rt controller.Runtime, log *zap.Logger) error {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		case <-rt.EventCh():
		}
		boot, err := safe.ReaderGet[*resources.Boot](ctx, rt, resources.NewBoot(c.Node).Metadata())
		if state.IsNotFoundError(err) {
			continue
		}
		if err != nil {
			return err
		}
		images, err := safe.ReaderGet[*resources.Policy](ctx, rt, resources.NewPolicy(Images).Metadata())
		if state.IsNotFoundError(err) {
			continue
		}
		if err != nil {
			return err
		}
		// The next round repeats a failed report.
		if err := c.report(ctx, *boot.TypedSpec(), images.TypedSpec().Problem); err != nil && ctx.Err() == nil {
			log.Warn("policy status not written", zap.Error(err))
		}
	}
}

func (c *Report) report(ctx context.Context, boot resources.BootSpec, problem string) error {
	host, err := c.Observe(ctx)
	if err != nil {
		problem = "agent unreachable: " + err.Error()
	}
	return errors.Join(
		c.patch(ctx, Images, api.ImageGuardNode{
			ObservedGeneration: host.Cached.Generation, Digest: host.Cached.Digest, Mode: host.Mode,
			Connected: host.Connected, LastFailure: host.Failure, Problem: problem,
		}),
		c.patch(ctx, Updates, api.NodeObservation{
			UID: boot.NodeUID, BootID: boot.BootID, KairosVersion: host.Kairos, K3sVersion: boot.K3sVersion,
			AgentVersion: host.Version, OperatorVersion: c.Version,
		}),
	)
}

// patch merges only this node's entry. The API server drops unchanged writes.
func (c *Report) patch(ctx context.Context, resource string, entry any) error {
	data, err := json.Marshal(map[string]any{"status": map[string]any{"nodes": map[string]any{c.Node: entry}}})
	if err != nil {
		return err
	}
	_, err = c.Client.Resource(api.GroupVersion.WithResource(resource)).Patch(ctx, "default", types.MergePatchType, data, metav1.PatchOptions{}, "status")
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}
