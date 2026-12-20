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
	"google.golang.org/protobuf/proto"
)

type Plugin struct {
	Executable string
	Connected  *atomic.Bool
}

func (p Plugin) hook() *api.Hook {
	return &api.Hook{Path: p.Executable, Args: []string{p.Executable, "imageguard-hook"}}
}

func (p Plugin) CreateContainer(context.Context, *api.PodSandbox, *api.Container) (*api.ContainerAdjustment, []*api.ContainerUpdate, error) {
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

func (p Plugin) Synchronize(context.Context, []*api.PodSandbox, []*api.Container) ([]*api.ContainerUpdate, error) {
	p.Connected.Store(true)
	return nil, nil
}
