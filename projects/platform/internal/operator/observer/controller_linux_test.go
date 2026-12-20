package observer

import (
	"context"
	"testing"
	"time"

	cosi "github.com/cosi-project/runtime/pkg/controller/runtime"
	"github.com/cosi-project/runtime/pkg/resource"
	"github.com/cosi-project/runtime/pkg/state"
	"github.com/cosi-project/runtime/pkg/state/impl/inmem"
	"github.com/google/uuid"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	framework "k8s.io/client-go/tools/cache/testing"

	"github.com/sphr2k/platform/projects/platform/internal/operator/resources"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

func TestBootObservationLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	st := state.WrapCore(inmem.NewState())
	engine, err := cosi.NewRuntime(st, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	source := framework.NewFakeControllerSource()
	host := protocol.Status{BootID: uuid.New()}
	node := new(corev1.Node)
	node.Name = "worker"
	node.UID = "node-1"
	node.Status.NodeInfo.BootID = host.BootID.String()
	source.Add(node)
	err = engine.RegisterController(&Controller{NodeName: node.Name, Source: source, Observe: func(context.Context) (protocol.Status, error) { return host, nil }})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- engine.Run(ctx) }()
	expect := func(uid string, confirmed bool) {
		t.Helper()
		_, err := st.WatchFor(ctx, resources.NewBoot("worker").Metadata(), state.WithCondition(func(r resource.Resource) (bool, error) {
			b, ok := r.(*resources.Boot)
			return ok && b.TypedSpec().NodeUID == uid && b.TypedSpec().Confirmed == confirmed, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
	}
	expect("node-1", true)
	changed := node.DeepCopy()
	changed.Status.NodeInfo.BootID = uuid.NewString()
	source.Modify(changed)
	expect("node-1", false)
	source.Delete(changed.DeepCopy())
	expect("", false)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("operator did not stop")
	}
}
