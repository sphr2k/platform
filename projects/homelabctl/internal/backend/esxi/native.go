package esxi

import (
	"context"
	"errors"
	"fmt"

	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/ovf/importer"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"
)

type NativeAPI struct {
	client *govmomi.Client
	finder *find.Finder
}

func NewNative(client *govmomi.Client) *Backend {
	api := &NativeAPI{client: client, finder: find.NewFinder(client.Client, true)}
	return New(api)
}

func (a *NativeAPI) Inspect(ctx context.Context, node config.Node) (Machine, error) {
	if _, err := a.setDatacenter(ctx, node.Placement.Datacenter); err != nil {
		return Machine{}, err
	}
	vm, err := a.finder.VirtualMachine(ctx, node.Name)
	if err != nil {
		var notFound *find.NotFoundError
		if errors.As(err, &notFound) {
			return Machine{Name: node.Name}, nil
		}
		return Machine{}, err
	}
	var properties mo.VirtualMachine
	if err := vm.Properties(ctx, vm.Reference(), []string{"name", "runtime.powerState", "config.extraConfig"}, &properties); err != nil {
		return Machine{}, err
	}
	managed := false
	if properties.Config != nil {
		for _, value := range properties.Config.ExtraConfig {
			option := value.GetOptionValue()
			if option.Key == "guestinfo.homelab.managed-by" && option.Value == "node-bootstrap" {
				managed = true
				break
			}
		}
	}
	return Machine{
		Exists:     true,
		Managed:    managed,
		ID:         vm.Reference().Value,
		Name:       properties.Name,
		PowerState: string(properties.Runtime.PowerState),
	}, nil
}

func (a *NativeAPI) Import(ctx context.Context, node config.Node) (Machine, error) {
	if node.Image.URL == "" {
		return Machine{}, fmt.Errorf("node %q has no OVA URL", node.Name)
	}
	dc, err := a.setDatacenter(ctx, node.Placement.Datacenter)
	if err != nil {
		return Machine{}, err
	}

	datastore, err := a.finder.Datastore(ctx, node.Storage.Datastore)
	if err != nil {
		return Machine{}, fmt.Errorf("find datastore %q: %w", node.Storage.Datastore, err)
	}
	host, err := a.findHost(ctx, node.Placement.ESXiHost)
	if err != nil {
		return Machine{}, err
	}
	pool, err := a.findPool(ctx, host, node.Placement.ResourcePool)
	if err != nil {
		return Machine{}, err
	}
	folder, err := a.finder.FolderOrDefault(ctx, node.Placement.Folder)
	if err != nil {
		return Machine{}, fmt.Errorf("find VM folder %q: %w", node.Placement.Folder, err)
	}

	archive := &importer.TapeArchive{
		Path:   node.Image.URL,
		Opener: importer.Opener{Client: a.client.Client},
	}
	const descriptor = "*.ovf"
	opts, err := importer.Spec(descriptor, archive, false, false)
	if err != nil {
		return Machine{}, fmt.Errorf("read OVA spec: %w", err)
	}
	opts.Name = &node.Name
	opts.DiskProvisioning = string(types.OvfCreateImportSpecParamsDiskProvisioningTypeThin)
	for index := range opts.NetworkMapping {
		opts.NetworkMapping[index].Network = node.Placement.Portgroup
	}

	imp := &importer.Importer{
		Name:         node.Name,
		Client:       a.client.Client,
		Finder:       a.finder,
		Datacenter:   dc,
		Datastore:    datastore,
		ResourcePool: pool,
		Host:         host,
		Folder:       folder,
		Archive:      archive,
		Log: func(string) (int, error) {
			return 0, nil
		},
	}
	ref, err := imp.Import(ctx, descriptor, *opts)
	if err != nil {
		return Machine{}, err
	}
	return Machine{Exists: true, ID: ref.Value, Name: node.Name, PowerState: string(types.VirtualMachinePowerStatePoweredOff)}, nil
}

func (a *NativeAPI) setDatacenter(ctx context.Context, name string) (*object.Datacenter, error) {
	dc, err := a.finder.Datacenter(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("find datacenter %q: %w", name, err)
	}
	a.finder.SetDatacenter(dc)
	return dc, nil
}

func (a *NativeAPI) Configure(ctx context.Context, machine Machine, node config.Node, userData string) error {
	vm := a.vm(machine)
	extra := GuestInfo(node, []byte(userData))
	baseExtra := make([]types.BaseOptionValue, len(extra))
	for index := range extra {
		baseExtra[index] = &extra[index]
	}
	spec := types.VirtualMachineConfigSpec{
		NumCPUs:     int32(node.Resources.CPU),
		MemoryMB:    int64(node.Resources.MemoryMiB),
		ExtraConfig: baseExtra,
	}
	task, err := vm.Reconfigure(ctx, spec)
	if err != nil {
		return err
	}
	if err := task.Wait(ctx); err != nil {
		return err
	}
	if err := a.resizeDisk(ctx, vm, node); err != nil {
		return err
	}
	if node.Debug.SerialConsole.Enabled {
		if err := a.ensureSerialConsole(ctx, vm, node); err != nil {
			return err
		}
	}
	return nil
}

func (a *NativeAPI) PowerOn(ctx context.Context, machine Machine) error {
	task, err := a.vm(machine).PowerOn(ctx)
	if err != nil {
		return err
	}
	return task.Wait(ctx)
}

func (a *NativeAPI) Destroy(ctx context.Context, machine Machine) error {
	vm := a.vm(machine)
	if machine.PowerState == string(types.VirtualMachinePowerStatePoweredOn) {
		task, err := vm.PowerOff(ctx)
		if err != nil {
			return err
		}
		if err := task.Wait(ctx); err != nil {
			return err
		}
	}
	task, err := vm.Destroy(ctx)
	if err != nil {
		return err
	}
	return task.Wait(ctx)
}

func (a *NativeAPI) Adopt(ctx context.Context, machine Machine, node config.Node, userData string) error {
	return fmt.Errorf("pet adoption is locked until the reviewed guest-side cutover implementation is enabled")
}

func (a *NativeAPI) findHost(ctx context.Context, name string) (*object.HostSystem, error) {
	if name == "" {
		host, err := a.finder.HostSystemOrDefault(ctx, "")
		if err != nil {
			return nil, fmt.Errorf("find default ESXi host: %w", err)
		}
		return host, nil
	}
	host, err := a.finder.HostSystem(ctx, name)
	if err == nil {
		return host, nil
	}
	defaultHost, defaultErr := a.finder.HostSystemOrDefault(ctx, "")
	if defaultErr != nil {
		return nil, fmt.Errorf("find ESXi host %q: %w", name, err)
	}
	return defaultHost, nil
}

func (a *NativeAPI) findPool(ctx context.Context, host *object.HostSystem, name string) (*object.ResourcePool, error) {
	if name != "" {
		pool, err := a.finder.ResourcePool(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("find resource pool %q: %w", name, err)
		}
		return pool, nil
	}
	pool, err := host.ResourcePool(ctx)
	if err != nil {
		return nil, fmt.Errorf("find host resource pool: %w", err)
	}
	return pool, nil
}

func (a *NativeAPI) resizeDisk(ctx context.Context, vm *object.VirtualMachine, node config.Node) error {
	if node.Storage.DiskGiB <= 0 {
		return nil
	}
	devices, err := vm.Device(ctx)
	if err != nil {
		return err
	}
	disks := devices.SelectByType((*types.VirtualDisk)(nil))
	if len(disks) == 0 {
		return fmt.Errorf("VM has no virtual disk")
	}
	disk := disks[0].(*types.VirtualDisk)
	targetKB := int64(node.Storage.DiskGiB) * 1024 * 1024
	if disk.CapacityInKB >= targetKB {
		return nil
	}
	file, err := virtualDiskFile(disk)
	if err != nil {
		return err
	}
	dc, err := a.setDatacenter(ctx, node.Placement.Datacenter)
	if err != nil {
		return err
	}
	task, err := object.NewVirtualDiskManager(a.client.Client).ExtendVirtualDisk(ctx, file, dc, targetKB, nil)
	if err != nil {
		return err
	}
	return task.Wait(ctx)
}

func virtualDiskFile(disk *types.VirtualDisk) (string, error) {
	backing, ok := disk.Backing.(types.BaseVirtualDeviceFileBackingInfo)
	if !ok || backing.GetVirtualDeviceFileBackingInfo().FileName == "" {
		return "", fmt.Errorf("virtual disk has no file backing")
	}
	return backing.GetVirtualDeviceFileBackingInfo().FileName, nil
}

func (a *NativeAPI) ensureSerialConsole(ctx context.Context, vm *object.VirtualMachine, node config.Node) error {
	devices, err := vm.Device(ctx)
	if err != nil {
		return err
	}
	if _, err := devices.FindSerialPort(""); err == nil {
		return nil
	}
	serial, err := devices.CreateSerialPort()
	if err != nil {
		return err
	}
	path := fmt.Sprintf("[%s] %s/%s-serial.log", node.Storage.Datastore, node.Name, node.Name)
	devices.ConnectSerialPort(serial, path, false, "")
	return vm.AddDevice(ctx, serial)
}

func (a *NativeAPI) vm(machine Machine) *object.VirtualMachine {
	return object.NewVirtualMachine(a.client.Client, types.ManagedObjectReference{Type: "VirtualMachine", Value: machine.ID})
}
