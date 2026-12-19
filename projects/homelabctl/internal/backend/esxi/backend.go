package esxi

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"fmt"

	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/vmware/govmomi/vim25/types"
)

type Machine struct {
	Exists     bool
	Managed    bool
	ID         string
	Name       string
	PowerState string
}

type API interface {
	Inspect(context.Context, config.Node) (Machine, error)
	Import(context.Context, config.Node) (Machine, error)
	Configure(context.Context, Machine, config.Node, string) error
	PowerOn(context.Context, Machine) error
	Destroy(context.Context, Machine) error
	Adopt(context.Context, Machine, config.Node, string) error
}

type Backend struct {
	api API
}

func New(api API) *Backend {
	return &Backend{api: api}
}

func (b *Backend) Inspect(ctx context.Context, node config.Node) (backend.State, error) {
	machine, err := b.api.Inspect(ctx, node)
	if err != nil {
		return backend.State{}, err
	}
	return backend.State{
		Exists: machine.Exists,
		ID:     machine.ID,
		Name:   machine.Name,
		Status: machine.PowerState,
		IPv4:   node.Network.IPv4.Address,
	}, nil
}

func (b *Backend) Create(ctx context.Context, node config.Node, userData string) (backend.CreateResult, error) {
	machine, err := b.api.Import(ctx, node)
	if err != nil {
		return backend.CreateResult{}, fmt.Errorf("import OVA: %w", err)
	}
	if err := b.api.Configure(ctx, machine, node, userData); err != nil {
		return backend.CreateResult{}, fmt.Errorf("configure VM: %w", err)
	}
	if err := b.api.PowerOn(ctx, machine); err != nil {
		return backend.CreateResult{}, fmt.Errorf("power on VM: %w", err)
	}
	return backend.CreateResult{
		ProviderID: machine.ID,
		PublicIPv4: "", // ESXi VMs don't get a public IPv4 from the provider
	}, nil
}

func (b *Backend) Delete(ctx context.Context, node config.Node) error {
	machine, err := b.api.Inspect(ctx, node)
	if err != nil {
		return err
	}
	if !machine.Exists {
		return fmt.Errorf("VM %q not found", node.Name)
	}
	if !machine.Managed {
		return fmt.Errorf("VM %q is not owned by node-bootstrap", node.Name)
	}
	return b.api.Destroy(ctx, machine)
}

func (b *Backend) Verify(ctx context.Context, node config.Node) error {
	machine, err := b.api.Inspect(ctx, node)
	if err != nil {
		return err
	}
	if !machine.Exists {
		return fmt.Errorf("VM %q not found", node.Name)
	}
	if machine.PowerState != string(types.VirtualMachinePowerStatePoweredOn) {
		return fmt.Errorf("VM %q power state is %s, want poweredOn", node.Name, machine.PowerState)
	}
	return nil
}

func (b *Backend) Update(context.Context, config.Node) error {
	return nil
}

func (b *Backend) Adopt(ctx context.Context, node config.Node, userData string) (backend.CreateResult, error) {
	machine, err := b.api.Inspect(ctx, node)
	if err != nil {
		return backend.CreateResult{}, err
	}
	if !machine.Exists {
		return backend.CreateResult{}, fmt.Errorf("pet VM %q not found", node.Name)
	}
	err = b.api.Adopt(ctx, machine, node, userData)
	if err != nil {
		return backend.CreateResult{}, err
	}
	return backend.CreateResult{
		ProviderID: machine.ID,
		PublicIPv4: "",
	}, nil
}

func GuestInfo(node config.Node, userData []byte) []types.OptionValue {
	metadata := []byte(fmt.Sprintf("instance-id: %s\nlocal-hostname: %s\n", node.Name, node.Name))
	return []types.OptionValue{
		{Key: "guestinfo.userdata", Value: gzipBase64(userData)},
		{Key: "guestinfo.userdata.encoding", Value: "gzip+base64"},
		{Key: "guestinfo.metadata", Value: gzipBase64(metadata)},
		{Key: "guestinfo.metadata.encoding", Value: "gzip+base64"},
		{Key: "disk.EnableUUID", Value: "TRUE"},
		{Key: "guestinfo.homelab.managed-by", Value: "node-bootstrap"},
	}
}

func gzipBase64(data []byte) string {
	var buf bytes.Buffer
	writer := gzip.NewWriter(&buf)
	_, _ = writer.Write(data)
	_ = writer.Close()
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}
