// Package runtime wires the in-memory COSI engine to node-local controllers.
package runtime

import (
	"context"

	cosi "github.com/cosi-project/runtime/pkg/controller/runtime"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/scheme"
	core "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/record"

	"github.com/sphr2k/platform/projects/platform/internal/operator/nodeconfig"
	"github.com/sphr2k/platform/projects/platform/internal/operator/observer"
	"github.com/sphr2k/platform/projects/platform/internal/operator/policy"
	"github.com/sphr2k/platform/projects/platform/internal/operator/resources"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

func Run(ctx context.Context, client core.CoreV1Interface, policies dynamic.Interface, name, version string, pod *corev1.ObjectReference) error {
	logger, err := zap.NewProduction()
	if err != nil {
		return err
	}
	defer func() { _ = logger.Sync() }()
	engine, err := cosi.NewRuntime(resources.NewState(), logger)
	if err != nil {
		return err
	}
	observe := func(ctx context.Context) (protocol.Status, error) { return protocol.Observe(ctx, protocol.Socket) }
	err = engine.RegisterController(&observer.Controller{
		NodeName: name,
		Source:   cache.NewListWatchFromClient(client.RESTClient(), "nodes", "", fields.OneTermEqualSelector("metadata.name", name)),
		Observe:  observe,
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
	if err := engine.RegisterController(&policy.Report{Node: name, Version: version, Client: policies, Observe: observe}); err != nil {
		return err
	}
	apply := func(ctx context.Context, files []protocol.NodeConfigFile) ([]protocol.NodeConfigFailure, error) {
		return protocol.ApplyNodeConfig(ctx, protocol.Socket, files)
	}
	if err := engine.RegisterController(&nodeconfig.Controller{Node: name, Client: policies, Apply: apply}); err != nil {
		return err
	}
	events := record.NewBroadcaster()
	defer events.Shutdown()
	events.StartRecordingToSink(&core.EventSinkImpl{Interface: client.Events(pod.Namespace)})
	recorder := events.NewRecorder(scheme.Scheme, corev1.EventSource{Component: "platform-operator", Host: name})
	if err := engine.RegisterController(&observer.AgentVersion{
		Node: name, Want: version, Observe: observe,
		Warn: func(message string) { recorder.Event(pod, corev1.EventTypeWarning, "AgentVersionMismatch", message) },
	}); err != nil {
		return err
	}
	return engine.Run(ctx)
}
