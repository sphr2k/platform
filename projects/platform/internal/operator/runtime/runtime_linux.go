// Package runtime wires the in-memory COSI engine to node-local controllers.
package runtime

import (
	"context"

	cosi "github.com/cosi-project/runtime/pkg/controller/runtime"
	"go.uber.org/zap"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"

	"github.com/sphr2k/platform/projects/platform/internal/operator/observer"
	"github.com/sphr2k/platform/projects/platform/internal/operator/policy"
	"github.com/sphr2k/platform/projects/platform/internal/operator/resources"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

func Run(ctx context.Context, client rest.Interface, policies dynamic.Interface, name string) error {
	logger, err := zap.NewProduction()
	if err != nil {
		return err
	}
	defer func() { _ = logger.Sync() }()
	engine, err := cosi.NewRuntime(resources.NewState(), logger)
	if err != nil {
		return err
	}
	err = engine.RegisterController(&observer.Controller{
		NodeName: name,
		Source:   cache.NewListWatchFromClient(client, "nodes", "", fields.OneTermEqualSelector("metadata.name", name)),
		Observe:  func(ctx context.Context) (protocol.Status, error) { return protocol.Observe(ctx, protocol.Socket) },
	})
	if err != nil {
		return err
	}
	for _, kind := range []string{policy.Images, policy.Updates} {
		if err := engine.RegisterController(&policy.Controller{Kind: kind, Client: policies}); err != nil {
			return err
		}
	}
	if err := engine.RegisterController(&policy.AuditSync{Node: name}); err != nil {
		return err
	}
	return engine.Run(ctx)
}
