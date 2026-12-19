package esxi

import (
	"testing"

	"github.com/vmware/govmomi/vim25/types"
)

func TestVirtualDiskFileReturnsBackingPath(t *testing.T) {
	disk := &types.VirtualDisk{VirtualDevice: types.VirtualDevice{
		Backing: &types.VirtualDiskFlatVer2BackingInfo{VirtualDeviceFileBackingInfo: types.VirtualDeviceFileBackingInfo{
			FileName: "[datastore] vm/root.vmdk",
		}},
	}}

	got, err := virtualDiskFile(disk)
	if err != nil {
		t.Fatalf("virtualDiskFile() error = %v", err)
	}
	if got != "[datastore] vm/root.vmdk" {
		t.Fatalf("virtualDiskFile() = %q", got)
	}
}
