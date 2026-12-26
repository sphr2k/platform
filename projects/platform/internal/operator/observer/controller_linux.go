package observer

import (
	"context"
	"fmt"
	"time"

	"github.com/cosi-project/runtime/pkg/controller"
	"github.com/cosi-project/runtime/pkg/safe"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/cache"

	"github.com/sphr2k/platform/projects/platform/internal/operator/resources"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

type Controller struct {
	NodeName string
	Source   cache.ListerWatcher
	Observe  func(context.Context) (protocol.Status, error)
}

func (*Controller) Name() string               { return "BootObserver" }
func (*Controller) Inputs() []controller.Input { return nil }
func (*Controller) Outputs() []controller.Output {
	return []controller.Output{{Type: resources.BootType, Kind: controller.OutputExclusive}}
}

func (c *Controller) Run(ctx context.Context, rt controller.Runtime, log *zap.Logger) error {
	store, informer := cache.NewInformerWithOptions(cache.InformerOptions{
		ListerWatcher: c.Source, ObjectType: &corev1.Node{},
		Handler: cache.ResourceEventHandlerFuncs{
			AddFunc:    func(any) { rt.QueueReconcile() },
			UpdateFunc: func(_, _ any) { rt.QueueReconcile() },
			DeleteFunc: func(any) { rt.QueueReconcile() },
		},
	})
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); informer.RunWithContext(ctx) }()
	defer func() { cancel(); <-done }()
	if !cache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
		return ctx.Err()
	}
	// Host agent restarts need not generate a Kubernetes event.
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	rt.QueueReconcile()
	previous := ""
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-rt.EventCh():
		case <-tick.C:
		}
		observation, err := c.sample(ctx, store)
		if ctx.Err() != nil {
			return nil
		}
		result := "boot identity confirmed"
		if err != nil {
			result = err.Error()
		}
		if previous != result {
			log.Info(result)
			previous = result
		}
		if err := safe.WriterModify(ctx, rt, resources.NewBoot(c.NodeName), func(b *resources.Boot) error {
			*b.TypedSpec() = observation
			return nil
		}); err != nil {
			return err
		}
		rt.ResetRestartBackoff()
	}
}

func (c *Controller) sample(ctx context.Context, store cache.Store) (resources.BootSpec, error) {
	var result resources.BootSpec
	obj, found, err := store.GetByKey(c.NodeName)
	if err != nil {
		return result, err
	}
	node, ok := obj.(*corev1.Node)
	if !found || !ok || node.UID == "" {
		return result, fmt.Errorf("node %s unavailable", c.NodeName)
	}
	result.NodeUID = string(node.UID)
	result.Labels = node.Labels
	result.K3sVersion = node.Status.NodeInfo.KubeletVersion
	host, err := c.Observe(ctx)
	if err != nil {
		return result, err
	}
	result.BootID = host.BootID.String()
	err = CheckBoot(node, host)
	result.Confirmed = err == nil
	return result, err
}
