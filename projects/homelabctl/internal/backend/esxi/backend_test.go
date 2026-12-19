package esxi_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"io"
	"testing"

	esxibackend "github.com/sphr2k/platform/projects/homelabctl/internal/backend/esxi"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

func decodeGzipBase64(value string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, err
	}
	reader, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

type fakeAPI struct {
	machine        esxibackend.Machine
	importCalls    int
	configureCalls int
	powerCalls     int
	destroyCalls   int
	adoptCalls     int
	configuredData string
}

func (f *fakeAPI) Inspect(context.Context, config.Node) (esxibackend.Machine, error) {
	return f.machine, nil
}

func (f *fakeAPI) Import(context.Context, config.Node) (esxibackend.Machine, error) {
	f.importCalls++
	f.machine = esxibackend.Machine{Exists: true, ID: "vm-42", Name: "edge-test", PowerState: "poweredOff"}
	return f.machine, nil
}

func (f *fakeAPI) Configure(_ context.Context, _ esxibackend.Machine, _ config.Node, userData string) error {
	f.configureCalls++
	f.configuredData = userData
	f.machine.Managed = true
	return nil
}

func (f *fakeAPI) PowerOn(context.Context, esxibackend.Machine) error {
	f.powerCalls++
	f.machine.PowerState = "poweredOn"
	return nil
}

func (f *fakeAPI) Destroy(context.Context, esxibackend.Machine) error {
	f.destroyCalls++
	f.machine = esxibackend.Machine{}
	return nil
}

func (f *fakeAPI) Adopt(_ context.Context, _ esxibackend.Machine, _ config.Node, userData string) error {
	f.adoptCalls++
	f.configuredData = userData
	return nil
}

func esxiNode(lifecycle config.Lifecycle) config.Node {
	return config.Node{
		Name:      "edge-test",
		Provider:  config.ProviderESXi,
		Lifecycle: lifecycle,
		Resources: config.Resources{CPU: 4, MemoryMiB: 8192},
		Storage:   config.Storage{Datastore: "SSD-NVMe", DiskGiB: 80},
		Placement: config.Placement{Portgroup: "VM Network", ESXiHost: "10.0.7.200"},
		Image:     config.Image{URL: "https://example.invalid/ubuntu.ova"},
	}
}

func TestCreateImportsConfiguresAndPowersOn(t *testing.T) {
	api := &fakeAPI{}
	backend := esxibackend.New(api)
	data := "#cloud-config\n"

	_, err := backend.Create(context.Background(), esxiNode(config.LifecycleDisposable), data)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if api.importCalls != 1 || api.configureCalls != 1 || api.powerCalls != 1 {
		t.Fatalf("calls import=%d configure=%d power=%d", api.importCalls, api.configureCalls, api.powerCalls)
	}
	if api.configuredData != data {
		t.Fatalf("configured data = %q", api.configuredData)
	}
}

func TestAdoptDoesNotImportDestroyOrPower(t *testing.T) {
	api := &fakeAPI{machine: esxibackend.Machine{Exists: true, Managed: true, ID: "vm-1", Name: "pet", PowerState: "poweredOn"}}
	backend := esxibackend.New(api)

	_, err := backend.Adopt(context.Background(), esxiNode(config.LifecyclePet), "baseline")
	if err != nil {
		t.Fatalf("Adopt() error = %v", err)
	}
	if api.adoptCalls != 1 || api.importCalls != 0 || api.destroyCalls != 0 || api.powerCalls != 0 {
		t.Fatalf("calls adopt=%d import=%d destroy=%d power=%d", api.adoptCalls, api.importCalls, api.destroyCalls, api.powerCalls)
	}
}

func TestDeleteRejectsVMNotOwnedByBootstrapper(t *testing.T) {
	api := &fakeAPI{machine: esxibackend.Machine{Exists: true, ID: "vm-1", Name: "foreign", PowerState: "poweredOn"}}
	backend := esxibackend.New(api)

	if err := backend.Delete(context.Background(), esxiNode(config.LifecycleDisposable)); err == nil {
		t.Fatal("Delete() error = nil, want ownership error")
	}
	if api.destroyCalls != 0 {
		t.Fatalf("destroy calls = %d, want 0", api.destroyCalls)
	}
}

func TestGuestInfoEncodesUserDataAndMetadata(t *testing.T) {
	node := esxiNode(config.LifecycleDisposable)
	options := esxibackend.GuestInfo(node, []byte("#cloud-config\npackages: []\n"))
	values := make(map[string]string)
	for _, option := range options {
		values[option.Key] = option.Value.(string)
	}
	if values["guestinfo.userdata.encoding"] != "gzip+base64" || values["guestinfo.metadata.encoding"] != "gzip+base64" {
		t.Fatalf("encodings = %#v", values)
	}
	decoded, err := decodeGzipBase64(values["guestinfo.userdata"])
	if err != nil {
		t.Fatalf("decode userdata: %v", err)
	}
	if string(decoded) != "#cloud-config\npackages: []\n" {
		t.Fatalf("userdata = %q", decoded)
	}
	metadata, err := decodeGzipBase64(values["guestinfo.metadata"])
	if err != nil {
		t.Fatalf("decode metadata: %v", err)
	}
	if string(metadata) != "instance-id: edge-test\nlocal-hostname: edge-test\n" {
		t.Fatalf("metadata = %q", metadata)
	}
}

func TestVerifyRequiresPoweredOnVM(t *testing.T) {
	api := &fakeAPI{machine: esxibackend.Machine{Exists: true, ID: "vm-1", PowerState: "poweredOff"}}
	backend := esxibackend.New(api)
	if err := backend.Verify(context.Background(), esxiNode(config.LifecycleDisposable)); err == nil {
		t.Fatal("Verify() error = nil, want powered-off error")
	}
}
