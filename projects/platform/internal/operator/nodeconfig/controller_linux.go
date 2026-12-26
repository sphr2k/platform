// Package nodeconfig sends the configuration files of this node to its agent.
package nodeconfig

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cosi-project/runtime/pkg/controller"
	"github.com/cosi-project/runtime/pkg/safe"
	"github.com/cosi-project/runtime/pkg/state"
	"go.uber.org/zap"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/cache"

	api "github.com/sphr2k/platform/projects/platform/api/v1alpha1"
	"github.com/sphr2k/platform/projects/platform/internal/operator/resources"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

var resource = api.GroupVersion.WithResource("nodeconfigpolicies")

// Controller keeps the host in line with every policy that selects the node.
type Controller struct {
	Node   string
	Client dynamic.Interface
	Apply  func(context.Context, []protocol.NodeConfigFile) ([]protocol.NodeConfigFailure, error)
}

func (*Controller) Name() string { return "NodeConfig" }
func (*Controller) Inputs() []controller.Input {
	return []controller.Input{{Namespace: "operator", Type: resources.BootType, Kind: controller.InputWeak}}
}
func (*Controller) Outputs() []controller.Output { return nil }

func (c *Controller) Run(ctx context.Context, rt controller.Runtime, log *zap.Logger) error {
	client := c.Client.Resource(resource)
	store, informer := cache.NewInformerWithOptions(cache.InformerOptions{
		ListerWatcher: &cache.ListWatch{
			ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) { return client.List(ctx, o) },
			WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
				return client.Watch(ctx, o)
			},
		},
		ObjectType: &unstructured.Unstructured{},
		Handler: cache.ResourceEventHandlerFuncs{
			AddFunc: func(any) { rt.QueueReconcile() },
			UpdateFunc: func(before, after any) {
				// Status reports of the nodes do not change the generation.
				a, _ := before.(*unstructured.Unstructured)
				b, _ := after.(*unstructured.Unstructured)
				if a == nil || b == nil || a.GetGeneration() != b.GetGeneration() {
					rt.QueueReconcile()
				}
			},
			DeleteFunc: func(any) { rt.QueueReconcile() },
		},
	})
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); informer.RunWithContext(ctx) }()
	defer func() { cancel(); <-done }()
	// Without a complete list a missing policy would look like a deleted one.
	if !cache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
		return ctx.Err()
	}
	// The agent corrects drift on each round, also after a reboot.
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	rt.QueueReconcile()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		case <-rt.EventCh():
		}
		boot, err := safe.ReaderGet[*resources.Boot](ctx, rt, resources.NewBoot(c.Node).Metadata())
		if err != nil && !state.IsNotFoundError(err) {
			return err
		}
		if err != nil || boot.TypedSpec().NodeUID == "" {
			continue // The labels are not known yet.
		}
		policies, err := decode(store.List())
		if err != nil {
			return err
		}
		// The next round repeats a failed report.
		if err := c.reconcile(ctx, policies, boot.TypedSpec().Labels); err != nil && ctx.Err() == nil {
			log.Warn("node config status not written", zap.Error(err))
		}
		rt.ResetRestartBackoff()
	}
}

func decode(objects []any) ([]api.NodeConfigPolicy, error) {
	policies := make([]api.NodeConfigPolicy, len(objects))
	for i, raw := range objects {
		obj, ok := raw.(*unstructured.Unstructured)
		if !ok {
			return nil, fmt.Errorf("unexpected object %T", raw)
		}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &policies[i]); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(policies, func(a, b api.NodeConfigPolicy) int { return strings.Compare(a.Name, b.Name) })
	return policies, nil
}

func selects(p api.NodeConfigPolicy, node map[string]string) bool {
	return labels.SelectorFromSet(p.Spec.NodeSelector).Matches(labels.Set(node))
}

// reconcile applies the policies, which are sorted by name, and reports the
// result of each one.
func (c *Controller) reconcile(ctx context.Context, policies []api.NodeConfigPolicy, node map[string]string) error {
	var files []protocol.NodeConfigFile
	owner := map[string]string{}
	for _, p := range policies {
		if !selects(p, node) {
			continue
		}
		for _, f := range p.Spec.Files {
			if _, taken := owner[f.Path]; !taken {
				owner[f.Path] = p.Name
				files = append(files, protocol.NodeConfigFile(f))
			}
		}
	}
	failures, applyErr := c.Apply(ctx, files)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	failed := map[string]string{}
	for _, f := range failures {
		failed[f.Path] = f.Message
	}

	var errs []error
	for _, p := range policies {
		current, reported := p.Status.Nodes[c.Node]
		if !selects(p, node) {
			if reported {
				errs = append(errs, c.patch(ctx, p.Name, nil))
			}
			continue
		}
		entry := api.NodeConfigNode{ObservedGeneration: p.Generation, State: "Applied"}
		if applyErr != nil {
			entry.State, entry.Message = "Failed", applyErr.Error()
		} else {
			more := 0
			for _, f := range p.Spec.Files {
				message, bad := failed[f.Path]
				if owner[f.Path] != p.Name {
					message, bad = "already set by policy "+owner[f.Path], true
				}
				if bad && entry.State == "Failed" {
					more++
				} else if bad {
					entry.State, entry.Path, entry.Message = "Failed", f.Path, message
				}
			}
			if more > 0 {
				entry.Message += fmt.Sprintf(" (and %d more files failed)", more)
			}
		}
		if !reported || current != entry {
			errs = append(errs, c.patch(ctx, p.Name, entry))
		}
	}
	return errors.Join(errs...)
}

// patch merges only this node's entry. A nil entry removes it.
func (c *Controller) patch(ctx context.Context, name string, entry any) error {
	data, err := json.Marshal(map[string]any{"status": map[string]any{"nodes": map[string]any{c.Node: entry}}})
	if err != nil {
		return err
	}
	_, err = c.Client.Resource(resource).Patch(ctx, name, types.MergePatchType, data, metav1.PatchOptions{}, "status")
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}
