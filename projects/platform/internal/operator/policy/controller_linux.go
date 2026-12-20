// Package policy projects named Kubernetes policies into volatile COSI state.
package policy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	_ "time/tzdata"

	"github.com/cosi-project/runtime/pkg/controller"
	"github.com/cosi-project/runtime/pkg/safe"
	"go.uber.org/zap"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/cache"

	api "github.com/sphr2k/platform/projects/platform/api/v1alpha1"
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
	"github.com/sphr2k/platform/projects/platform/internal/inventory"
	"github.com/sphr2k/platform/projects/platform/internal/operator/resources"
)

const (
	Images  = "imageguardpolicies"
	Updates = "nodeupdatepolicies"
)

type Controller struct {
	Kind   string
	Client dynamic.Interface
}

func (c *Controller) Name() string             { return "Watch-" + c.Kind }
func (*Controller) Inputs() []controller.Input { return nil }
func (*Controller) Outputs() []controller.Output {
	return []controller.Output{{Type: resources.PolicyType, Kind: controller.OutputShared}}
}

func (c *Controller) Run(ctx context.Context, rt controller.Runtime, log *zap.Logger) error {
	client := c.Client.Resource(api.GroupVersion.WithResource(c.Kind))
	source := &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			o.FieldSelector = "metadata.name=default"
			return client.List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			o.FieldSelector = "metadata.name=default"
			return client.Watch(ctx, o)
		},
	}
	store, informer := cache.NewInformerWithOptions(cache.InformerOptions{
		ListerWatcher: source, ObjectType: &unstructured.Unstructured{},
		Handler: cache.ResourceEventHandlerFuncs{
			AddFunc: func(any) { rt.QueueReconcile() }, UpdateFunc: func(_, _ any) { rt.QueueReconcile() }, DeleteFunc: func(any) { rt.QueueReconcile() },
		},
	})
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); informer.RunWithContext(ctx) }()
	defer func() { cancel(); <-done }()
	if !cache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
		return ctx.Err()
	}
	rt.QueueReconcile()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-rt.EventCh():
		}
		raw, _, err := store.GetByKey("default")
		if err != nil {
			return err
		}
		obj, _ := raw.(*unstructured.Unstructured)
		next, problem := snapshot(c.Kind, obj)
		var before, after resources.PolicySpec
		err = safe.WriterModify(ctx, rt, resources.NewPolicy(c.Kind), func(p *resources.Policy) error {
			before = *p.TypedSpec()
			after = transition(c.Kind, before, next, problem)
			*p.TypedSpec() = after
			return nil
		})
		if err != nil {
			return err
		}
		if before != after {
			log.Info("policy observation", zap.String("resource", c.Kind), zap.Int64("generation", after.Generation), zap.String("digest", after.Digest), zap.String("problem", after.Problem))
		}
		rt.ResetRestartBackoff()
	}
}

func transition(kind string, previous, next resources.PolicySpec, err error) resources.PolicySpec {
	if err == nil {
		return next
	}
	if kind != Images {
		previous = resources.PolicySpec{}
	}
	previous.Problem = err.Error()
	return previous
}

var minor = regexp.MustCompile("^[1-9][0-9]*[.][0-9]+$")

func compile(kind string, fields map[string]any) (any, error) {
	decode := func(dst any) error {
		return runtime.DefaultUnstructuredConverter.FromUnstructuredWithValidation(fields, dst, true)
	}
	switch kind {
	case Images:
		var s api.ImageGuardPolicySpec
		if err := decode(&s); err != nil {
			return nil, err
		}
		return imageguard.Compile(s)
	case Updates:
		var s api.NodeUpdatePolicySpec
		if err := decode(&s); err != nil {
			return nil, err
		}
		if s.MaxUnavailable != 1 || !minor.MatchString(string(s.Kairos)) || !minor.MatchString(string(s.Kubernetes)) {
			return nil, errors.New("invalid update limits or versions")
		}
		w := s.MaintenanceWindow
		window := inventory.Window{Timezone: w.Timezone, ControlPlane: string(w.ControlPlane), Worker: string(w.Worker)}
		return s, window.Validate()
	default:
		return nil, errors.New("unknown policy")
	}
}

func snapshot(kind string, obj *unstructured.Unstructured) (resources.PolicySpec, error) {
	var result resources.PolicySpec
	if obj == nil || obj.GetDeletionTimestamp() != nil || obj.GetUID() == "" || obj.GetGeneration() < 1 || obj.GetName() != "default" {
		return result, errors.New("policy unavailable")
	}
	fields, ok := obj.Object["spec"].(map[string]any)
	if !ok {
		return result, errors.New("missing policy spec")
	}
	doc, err := compile(kind, fields)
	if err != nil {
		return result, err
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return result, err
	}
	source, err := json.Marshal(fields)
	if err != nil {
		return result, err
	}
	return resources.PolicySpec{UID: string(obj.GetUID()), Generation: obj.GetGeneration(), Document: string(source), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(data))}, nil
}
