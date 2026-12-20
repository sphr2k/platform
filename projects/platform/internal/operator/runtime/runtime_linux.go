// Package runtime wires the in-memory COSI engine to node-local controllers.
package runtime

import (
	"context"

	cosi "github.com/cosi-project/runtime/pkg/controller/runtime"
	"github.com/cosi-project/runtime/pkg/state"
	"github.com/cosi-project/runtime/pkg/state/impl/inmem"
	"go.uber.org/zap"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"

	"github.com/sphr2k/platform/projects/platform/internal/operator/observer"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

func Run(ctx context.Context, client rest.Interface, name string) error {
	logger, err := zap.NewProduction()
	if err != nil {
		return err
	}
	defer func() { _ = logger.Sync() }()
	engine, err := cosi.NewRuntime(state.WrapCore(inmem.NewState()), logger)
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
	return engine.Run(ctx)
}
