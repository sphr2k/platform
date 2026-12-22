// Package nri installs a host-side OCI hook. No registry or containerd calls
// are made from the runtime's synchronous adjustment callbacks.
package nri

import (
	"context"
	"errors"
	"log"
	"sync/atomic"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
	"github.com/sphr2k/platform/projects/platform/internal/agent/peer"
	"google.golang.org/protobuf/proto"
)

type Plugin struct {
	Executable string
	Connected  *atomic.Bool
	// Peers learns which container each runtime ID belongs to.
	Peers *peer.Registry
}

func (p Plugin) hook() *api.Hook {
	return &api.Hook{Path: p.Executable, Args: []string{p.Executable, "imageguard-hook"}}
}

func (p Plugin) CreateContainer(_ context.Context, pod *api.PodSandbox, c *api.Container) (*api.ContainerAdjustment, []*api.ContainerUpdate, error) {
	p.Peers.Add(c.GetId(), peer.Container{Namespace: pod.GetNamespace(), Name: c.GetName()})
	return &api.ContainerAdjustment{Hooks: &api.Hooks{CreateRuntime: []*api.Hook{p.hook()}}}, nil, nil
}

func (p Plugin) ValidateContainerAdjustment(_ context.Context, r *api.ValidateContainerAdjustmentRequest) error {
	for _, h := range r.GetAdjust().GetHooks().GetCreateRuntime() {
		if proto.Equal(h, p.hook()) {
			return nil
		}
	}
	return errors.New("ImageGuard hook missing or modified")
}

func (p Plugin) Run(ctx context.Context) {
	for ctx.Err() == nil {
		child, cancel := context.WithCancel(ctx)
		client, err := stub.New(p, stub.WithPluginName("imageguard"), stub.WithPluginIdx("42"), stub.WithOnClose(cancel))
		if err == nil {
			err = client.Run(child)
			p.Connected.Store(false)

		}
		cancel()
		if ctx.Err() != nil {
			return
		}
		log.Printf("NRI disconnected: %v", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (p Plugin) RemoveContainer(_ context.Context, _ *api.PodSandbox, c *api.Container) error {
	p.Peers.Remove(c.GetId())
	return nil
}

func (p Plugin) Synchronize(_ context.Context, pods []*api.PodSandbox, containers []*api.Container) ([]*api.ContainerUpdate, error) {
	namespaces := make(map[string]string, len(pods))
	for _, pod := range pods {
		namespaces[pod.GetId()] = pod.GetNamespace()
	}
	known := make(map[string]peer.Container, len(containers))
	for _, c := range containers {
		known[c.GetId()] = peer.Container{Namespace: namespaces[c.GetPodSandboxId()], Name: c.GetName()}
	}
	p.Peers.Replace(known)
	p.Connected.Store(true)
	return nil, nil
}
