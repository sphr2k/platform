package oci

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

func TestPlanIsReadOnlyAndShowsTheCompleteDependencyGraph(t *testing.T) {
	api := newFakeAPI()
	b := newBackend(api)

	got, err := b.Plan(context.Background(), ociNode())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"oci_core_vcn.worker", "oci_core_internet_gateway.worker", "oci_core_route_table.worker", "oci_core_security_list.worker", "oci_core_subnet.worker", "oci_core_instance.worker"}
	wantDetails := []string{
		"VCN homelab-oci-worker",
		"Internet Gateway homelab-oci-worker",
		"Route Table homelab-oci-worker-public",
		"Security List homelab-oci-worker",
		"Subnet homelab-oci-worker-public",
		"Compute Instance homelab-node-3 (VM.Standard.A1.Flex, 2 OCPU, 12 GiB RAM)",
	}
	if got.Action != "create" || !reflect.DeepEqual(got.Fields, want) || !reflect.DeepEqual(got.Details, wantDetails) {
		t.Fatalf("Plan() = %#v, want create fields %v and details %v", got, want, wantDetails)
	}
	if len(api.created) != 0 || len(api.updated) != 0 {
		t.Fatalf("Plan mutated OCI: create=%v update=%v", api.created, api.updated)
	}
}

func TestSafeErrorReportsOCIServiceCodeAndOperationWithoutProviderMessage(t *testing.T) {
	var _ common.ServiceError = testServiceError{}
	err := safeError(testServiceError{})
	if got, want := err.Error(), "OCI service error code=ServiceFailure operation=UpdateRouteTable"; got != want {
		t.Fatalf("safeError() = %q, want %q", got, want)
	}
}

func TestContainsStringMatchesEquivalentIPv6PrefixFormatting(t *testing.T) {
	if !containsString([]string{"2603:c020:802a:1400:0000:0000:0000:0000/64"}, "2603:c020:802a:1400::/64") {
		t.Fatal("containsString() did not recognize the existing OCI IPv6 prefix")
	}
}

type testServiceError struct{}

func (testServiceError) Error() string            { return "sensitive provider diagnostic" }
func (testServiceError) GetHTTPStatusCode() int   { return 500 }
func (testServiceError) GetMessage() string       { return "sensitive provider diagnostic" }
func (testServiceError) GetCode() string          { return "ServiceFailure" }
func (testServiceError) GetOpcRequestID() string  { return "request-id" }
func (testServiceError) GetOperationName() string { return "UpdateRouteTable" }

func TestPlanIncludesNetworkAdoptionUpdatesAlongsideInstanceCreate(t *testing.T) {
	api := newFakeAPI()
	api.resources[KindVCN] = []Resource{{Kind: KindVCN, ID: "vcn-1", Name: "homelab-oci-worker", CompartmentID: "tenancy", CIDRs: []string{"10.72.0.0/16"}, DNSLabel: "homelab"}}
	got, err := newBackend(api).Plan(context.Background(), ociNode())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"oci_core_vcn.worker", "oci_core_vcn.worker.freeform_tags", "oci_core_internet_gateway.worker", "oci_core_route_table.worker", "oci_core_security_list.worker", "oci_core_subnet.worker", "oci_core_instance.worker"}
	if got.Action != "create" || !reflect.DeepEqual(got.Fields, want) {
		t.Fatalf("Plan() omitted network adoption update or VM create: %#v", got)
	}
	if len(got.Details) < 2 || got.Details[1] != "VCN homelab-oci-worker ownership tags (update)" {
		t.Fatalf("Plan() details = %v, want readable VCN ownership tag update", got.Details)
	}
	for _, detail := range got.Details {
		if strings.Contains(detail, "oci_core_") || strings.Contains(detail, "freeform_tags") {
			t.Fatalf("Plan() exposed an internal OCI field in details: %q", detail)
		}
	}
}

func TestPlanReportsIPv6TransportDrift(t *testing.T) {
	api := newFakeAPI()
	backend := newBackend(api)
	if _, err := backend.Create(context.Background(), ociNode(), "#cloud-config\\n"); err != nil {
		t.Fatal(err)
	}
	api.resources[KindInstance][0].IPv6 = ""
	plan, err := backend.Plan(context.Background(), ociNode())
	if err != nil {
		t.Fatal(err)
	}
	if plan.Action != "update" || !contains(plan.Fields, "ipv6") {
		t.Fatalf("Plan() = %#v, want an IPv6 transport update", plan)
	}
}

func TestCreateResumesAfterPartialNetworkFailureWithoutDuplicatingVCN(t *testing.T) {
	api := newFakeAPI()
	api.failOnce = KindInternetGateway
	b := newBackend(api)

	if _, err := b.Create(context.Background(), ociNode(), "#cloud-config\nruncmd: [join]"); err == nil {
		t.Fatal("Create() succeeded after the gateway create was rejected")
	}
	got, err := b.Create(context.Background(), ociNode(), "#cloud-config\nruncmd: [join]")
	if err != nil {
		t.Fatal(err)
	}
	if got.ProviderID != "oci://instance-1" || got.PublicIPv4 != "203.0.113.17" {
		t.Fatalf("Create() = %#v", got)
	}
	want := []Kind{KindVCN, KindInternetGateway, KindInternetGateway, KindRouteTable, KindSecurityList, KindSubnet, KindInstance}
	if !reflect.DeepEqual(api.created, want) {
		t.Fatalf("create order = %v, want %v", api.created, want)
	}
	if api.resources[KindVCN][0].Tags["managed-by"] != "homelabctl" {
		t.Fatalf("native ownership tags missing from VCN: %#v", api.resources[KindVCN][0].Tags)
	}
}

func TestCreateRecoversInstanceAfterAmbiguousLaunchResponse(t *testing.T) {
	api := newFakeAPI()
	api.ambiguousOnce = KindInstance
	got, err := newBackend(api).Create(context.Background(), ociNode(), "#cloud-config\n")
	if err != nil {
		t.Fatal(err)
	}
	if got.ProviderID != "oci://instance-1" || len(api.resources[KindInstance]) != 1 {
		t.Fatalf("Create() = %#v, instances=%d; want recovered single instance", got, len(api.resources[KindInstance]))
	}
}

func TestPlanRejectsAmbiguousOrForeignResources(t *testing.T) {
	api := newFakeAPI()
	api.resources[KindVCN] = []Resource{
		{Kind: KindVCN, ID: "vcn-foreign", Name: "homelab-oci-worker", CIDRs: []string{"10.72.0.0/16"}, Tags: map[string]string{"owner": "someone-else"}},
	}
	if _, err := newBackend(api).Plan(context.Background(), ociNode()); err == nil {
		t.Fatal("Plan() accepted a same-name VCN with foreign ownership tags")
	}
}

func TestPlanRejectsNetworkChildrenWhenVCNIsMissing(t *testing.T) {
	api := newFakeAPI()
	api.resources[KindInternetGateway] = []Resource{{Kind: KindInternetGateway, ID: "igw-1", Name: "homelab-oci-worker", CompartmentID: "tenancy", VCNID: "vcn-unexpected"}}
	if _, err := newBackend(api).Plan(context.Background(), ociNode()); err == nil {
		t.Fatal("Plan() accepted a network child without its owned VCN")
	}
}

func TestPlanRejectsNetworkChildFromAnotherVCN(t *testing.T) {
	api := newFakeAPI()
	api.resources[KindVCN] = []Resource{{Kind: KindVCN, ID: "vcn-1", Name: "homelab-oci-worker", CompartmentID: "tenancy", CIDRs: []string{"10.72.0.0/16"}, DNSLabel: "homelab"}}
	api.resources[KindInternetGateway] = []Resource{{Kind: KindInternetGateway, ID: "igw-1", Name: "homelab-oci-worker", CompartmentID: "tenancy", VCNID: "vcn-foreign"}}
	if _, err := newBackend(api).Plan(context.Background(), ociNode()); err == nil {
		t.Fatal("Plan() accepted a same-name gateway from another VCN")
	}
}

func TestUpdateReconcilesInstanceTags(t *testing.T) {
	api := newFakeAPI()
	b := newBackend(api)
	if _, err := b.Create(context.Background(), ociNode(), "#cloud-config\n"); err != nil {
		t.Fatal(err)
	}
	api.resources[KindInstance][0].Tags = nil
	if err := b.Update(context.Background(), ociNode()); err != nil {
		t.Fatal(err)
	}
	plan, err := b.Plan(context.Background(), ociNode())
	if err != nil || plan.Action != "noop" {
		t.Fatalf("Plan() after Update = %#v, %v; want noop", plan, err)
	}
	if api.resources[KindInstance][0].Tags["managed-by"] != managedBy {
		t.Fatal("Update() did not restore native instance ownership tags")
	}
}

func TestPlanDoesNotTreatProvisioningInstanceAsReplacementDrift(t *testing.T) {
	api := newFakeAPI()
	b := newBackend(api)
	if _, err := b.Create(context.Background(), ociNode(), "#cloud-config\n"); err != nil {
		t.Fatal(err)
	}
	api.resources[KindInstance][0].State = "PROVISIONING"
	if _, err := b.Plan(context.Background(), ociNode()); err == nil {
		t.Fatal("Plan() should stop safely while an OCI instance is transitioning")
	}
	if len(api.terminated) != 0 {
		t.Fatal("Plan() terminated an instance while it was provisioning")
	}
}

func TestReplaceTerminatesOnlyInstanceAndPreservesNetwork(t *testing.T) {
	api := newFakeAPI()
	b := newBackend(api)
	if _, err := b.Create(context.Background(), ociNode(), "#cloud-config\n"); err != nil {
		t.Fatal(err)
	}
	api.resources[KindInstance][0].Shape = "old-shape"
	plan, err := b.Plan(context.Background(), ociNode())
	if err != nil || plan.Action != "replace" {
		t.Fatalf("Plan() = %#v, %v; want replace", plan, err)
	}
	api.created = nil
	got, err := b.ReplaceInstance(context.Background(), ociNode(), "#cloud-config\nruncmd: [fresh-join]")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(api.terminated, []string{"instance-1"}) {
		t.Fatalf("terminated instances = %v", api.terminated)
	}
	if !reflect.DeepEqual(api.created, []Kind{KindInstance}) {
		t.Fatalf("replacement created resources %v, want only instance", api.created)
	}
	if len(api.resources[KindVCN]) != 1 || got.ProviderID != "oci://instance-2" {
		t.Fatalf("replacement lost network or returned wrong provider id: %#v", got)
	}
}

type fakeAPI struct {
	resources     map[Kind][]Resource
	created       []Kind
	updated       []Kind
	terminated    []string
	failOnce      Kind
	nextID        int
	instances     int
	ambiguousOnce Kind
}

func newFakeAPI() *fakeAPI { return &fakeAPI{resources: make(map[Kind][]Resource)} }

func (f *fakeAPI) List(_ context.Context, kind Kind, _, _, name string) ([]Resource, error) {
	var out []Resource
	for _, resource := range f.resources[kind] {
		if resource.Name == name {
			out = append(out, resource)
		}
	}
	return out, nil
}

func (f *fakeAPI) Create(_ context.Context, desired Resource, _ string) (Resource, error) {
	f.created = append(f.created, desired.Kind)
	if f.failOnce == desired.Kind {
		f.failOnce = ""
		return Resource{}, errors.New("simulated OCI failure")
	}
	f.nextID++
	desired.ID = stringID(desired.Kind, f.nextID)
	desired.State = "AVAILABLE"
	if desired.Kind == KindInstance {
		f.instances++
		desired.ID = "instance-" + string(rune('0'+f.instances))
		desired.State = "RUNNING"
		desired.PublicIPv4 = "203.0.113.17"
	}
	f.resources[desired.Kind] = append(f.resources[desired.Kind], desired)
	if f.ambiguousOnce == desired.Kind {
		f.ambiguousOnce = ""
		return Resource{}, errors.New("simulated response loss after server-side create")
	}
	return desired, nil
}

func (f *fakeAPI) Update(_ context.Context, desired Resource) (Resource, error) {
	f.updated = append(f.updated, desired.Kind)
	for i := range f.resources[desired.Kind] {
		if f.resources[desired.Kind][i].ID == desired.ID {
			if desired.Kind == KindInstance {
				f.resources[desired.Kind][i].Tags = desired.Tags
				return f.resources[desired.Kind][i], nil
			}
			f.resources[desired.Kind][i] = desired
			return desired, nil
		}
	}
	return Resource{}, errors.New("resource not found")
}

func (f *fakeAPI) EnableIPv6(_ context.Context, vcnID, subnetID string) error {
	for kind, id := range map[Kind]string{KindVCN: vcnID, KindSubnet: subnetID} {
		for index := range f.resources[kind] {
			if f.resources[kind][index].ID == id {
				f.resources[kind][index].IPv6Enabled = true
				if kind == KindSubnet {
					f.resources[kind][index].IPv6CIDR = "2001:db8:1::/64"
				}
			}
		}
	}
	for index := range f.resources[KindVCN] {
		if f.resources[KindVCN][index].ID == vcnID {
			f.resources[KindVCN][index].IPv6CIDRs = []string{"2001:db8::/56"}
		}
	}
	return nil
}

func (f *fakeAPI) AssignIPv6(_ context.Context, instanceID string) (string, error) {
	for index := range f.resources[KindInstance] {
		if f.resources[KindInstance][index].ID == instanceID {
			f.resources[KindInstance][index].IPv6 = "2001:db8:1::10"
			return f.resources[KindInstance][index].IPv6, nil
		}
	}
	return "", errors.New("instance not found")
}

func (f *fakeAPI) ResolveImage(context.Context, config.Node) (string, error) {
	return "image-ubuntu-arm64", nil
}
func (f *fakeAPI) AvailabilityDomain(context.Context, string, string) (string, error) {
	return "ad-1", nil
}
func (f *fakeAPI) TerminateInstance(_ context.Context, id string, preserveBootVolume bool) error {
	if preserveBootVolume {
		return errors.New("boot volume must be deleted")
	}
	f.terminated = append(f.terminated, id)
	for i := range f.resources[KindInstance] {
		if f.resources[KindInstance][i].ID == id {
			f.resources[KindInstance][i].State = "TERMINATED"
		}
	}
	return nil
}

type fakeLocker struct{}

func (fakeLocker) Lock(ctx context.Context) (context.Context, func(), error) {
	return ctx, func() {}, nil
}

func newBackend(api API) *Backend {
	return New(api, fakeLocker{}, Credentials{
		TenancyOCID: "tenancy", CompartmentOCID: "tenancy", UserOCID: "user",
		Fingerprint: "fingerprint", PrivateKey: "private-key-fixture", Region: "eu-frankfurt-1",
	})
}

func ociNode() config.Node {
	return config.Node{
		Name: "homelab-node-3", Provider: config.ProviderOCI, Lifecycle: config.LifecycleCattle,
		ProviderCredentials: config.ProviderCredentials{DopplerSecret: "OCI_CREDENTIALS"},
		Auth:                config.Auth{Username: "ubuntu", SSHPublicKey: "ssh-ed25519 AAAAfake"},
		Resources:           config.Resources{CPU: 2, MemoryMiB: 12288}, Storage: config.Storage{DiskGiB: 200},
		Placement: config.Placement{Location: "eu-frankfurt-1", ServerType: "VM.Standard.A1.Flex", AvailabilityDomain: "1", VCNCIDR: "10.72.0.0/16", SubnetCIDR: "10.72.0.0/24"},
		Image:     config.Image{Name: "ubuntu-24.04-arm64"},
	}
}

func stringID(kind Kind, n int) string { return string(kind) + "-" + string(rune('0'+n)) }

func contains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

var _ backend.Backend = (*Backend)(nil)
var _ backend.Planner = (*Backend)(nil)
var _ backend.InstanceReplacer = (*Backend)(nil)
