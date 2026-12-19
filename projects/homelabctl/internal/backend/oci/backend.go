package oci

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

const (
	managedBy       = "homelabctl"
	legacyManagedBy = "homelabctl-opentofu"
	clusterName     = "homelab"
	instanceName    = "homelab-node-3"
)

var resourceNames = map[Kind]string{
	KindVCN: "homelab-oci-worker", KindInternetGateway: "homelab-oci-worker",
	KindRouteTable: "homelab-oci-worker-public", KindSecurityList: "homelab-oci-worker",
	KindSubnet: "homelab-oci-worker-public", KindInstance: instanceName,
}

var resourceAddresses = map[Kind]string{
	KindVCN: "oci_core_vcn.worker", KindInternetGateway: "oci_core_internet_gateway.worker",
	KindRouteTable: "oci_core_route_table.worker", KindSecurityList: "oci_core_security_list.worker",
	KindSubnet: "oci_core_subnet.worker", KindInstance: "oci_core_instance.worker",
}

var dependencyOrder = []Kind{KindVCN, KindInternetGateway, KindRouteTable, KindSecurityList, KindSubnet, KindInstance}

type Backend struct {
	api         API
	locker      Locker
	credentials Credentials
}

func New(api API, locker Locker, credentials Credentials) *Backend {
	return &Backend{api: api, locker: locker, credentials: credentials}
}

func (b *Backend) Inspect(ctx context.Context, node config.Node) (backend.State, error) {
	if err := b.validate(node); err != nil {
		return backend.State{}, err
	}
	resources, err := b.discover(ctx, node)
	if err != nil {
		return backend.State{}, err
	}
	instance, ok := resources[KindInstance]
	if !ok || !isActiveInstance(instance.State) {
		return backend.State{Name: node.Name}, nil
	}
	return backend.State{
		Exists: true, Name: node.Name, ID: instance.ID, Status: strings.ToUpper(instance.State),
		IPv4: instance.PublicIPv4, IPv6: instance.IPv6, Type: instance.Shape, Location: node.Placement.Location,
		Image: node.Image.Name,
	}, nil
}

func (b *Backend) Plan(ctx context.Context, node config.Node) (backend.PlanResult, error) {
	if err := b.validate(node); err != nil {
		return backend.PlanResult{}, err
	}
	resources, err := b.discover(ctx, node)
	if err != nil {
		return backend.PlanResult{}, err
	}
	if instance, ok := resources[KindInstance]; ok && isActiveInstance(instance.State) && !strings.EqualFold(instance.State, "RUNNING") {
		return backend.PlanResult{}, fmt.Errorf("OCI worker is %s; refusing to plan a replacement unless it is RUNNING", instance.State)
	}
	desired, err := b.desired(ctx, node, resources, "#cloud-config\n")
	if err != nil {
		return backend.PlanResult{}, err
	}
	var missing, updates []string
	for _, want := range desired {
		got, ok := resources[want.Kind]
		if !ok || (want.Kind == KindInstance && !isActiveInstance(got.State)) {
			missing = append(missing, resourceAddresses[want.Kind])
			continue
		}
		if err := validateResourceOwnership(got, want); err != nil {
			return backend.PlanResult{}, err
		}
		if want.Kind == KindInstance {
			if instanceImmutableDrift(got, want) {
				return ociPlanResult("replace", []string{resourceAddresses[KindInstance]}, node), nil
			}
			if want.IPv6Enabled && got.IPv6 == "" {
				updates = append(updates, "ipv6")
			}
			if !tagsEqual(got.Tags, want.Tags) {
				updates = append(updates, resourceAddresses[KindInstance]+".freeform_tags")
			}
			continue
		}
		if immutableNetworkDrift(got, want) {
			return backend.PlanResult{}, fmt.Errorf("OCI %s %q has incompatible immutable configuration", want.Kind, want.Name)
		}
		if mutableNetworkDrift(got, want) {
			updates = append(updates, resourceAddresses[want.Kind])
		}
		if !tagsEqual(got.Tags, want.Tags) {
			updates = append(updates, resourceAddresses[want.Kind]+".freeform_tags")
		}
	}
	if len(missing) > 0 {
		if _, hasInstance := resources[KindInstance]; !hasInstance || !isActiveInstance(resources[KindInstance].State) {
			fields := append(missing, updates...)
			sortPlanFields(fields)
			return ociPlanResult("create", fields, node), nil
		}
		return ociPlanResult("update", append(missing, updates...), node), nil
	}
	if len(updates) > 0 {
		sortPlanFields(updates)
		return ociPlanResult("update", updates, node), nil
	}
	return backend.PlanResult{Action: "noop"}, nil
}

func ociPlanResult(action string, fields []string, node config.Node) backend.PlanResult {
	details := make([]string, 0, len(fields))
	labels := map[string]string{
		resourceAddresses[KindVCN]:             "VCN " + resourceNames[KindVCN],
		resourceAddresses[KindInternetGateway]: "Internet Gateway " + resourceNames[KindInternetGateway],
		resourceAddresses[KindRouteTable]:      "Route Table " + resourceNames[KindRouteTable],
		resourceAddresses[KindSecurityList]:    "Security List " + resourceNames[KindSecurityList],
		resourceAddresses[KindSubnet]:          "Subnet " + resourceNames[KindSubnet],
		resourceAddresses[KindInstance]: fmt.Sprintf("Compute Instance %s (%s, %d OCPU, %.0f GiB RAM)",
			node.Name, node.Placement.ServerType, node.Resources.CPU, float64(node.Resources.MemoryMiB)/1024),
		"ipv6": "Global IPv6 transport and WireGuard ingress",
	}
	for _, field := range fields {
		label := labels[field]
		if label == "" {
			for address, resource := range labels {
				if field == address+".freeform_tags" {
					label = resource + " ownership tags (update)"
					break
				}
			}
		}
		if label == "" {
			label = field
		}
		details = append(details, label)
	}
	return backend.PlanResult{Action: action, Fields: append([]string(nil), fields...), Details: details}
}

func sortPlanFields(fields []string) {
	rank := make(map[string]int, len(dependencyOrder))
	for index, kind := range dependencyOrder {
		rank[resourceAddresses[kind]] = index
		rank[resourceAddresses[kind]+".freeform_tags"] = index
	}
	sort.SliceStable(fields, func(i, j int) bool { return rank[fields[i]] < rank[fields[j]] })
}

func (b *Backend) Create(ctx context.Context, node config.Node, userData string) (backend.CreateResult, error) {
	if err := b.validate(node); err != nil {
		return backend.CreateResult{}, err
	}
	ctx, unlock, err := b.lock(ctx)
	if err != nil {
		return backend.CreateResult{}, err
	}
	defer unlock()
	resources, err := b.discover(ctx, node)
	if err != nil {
		return backend.CreateResult{}, err
	}
	if instance, ok := resources[KindInstance]; ok && isActiveInstance(instance.State) {
		return backend.CreateResult{}, fmt.Errorf("OCI worker %q already exists", node.Name)
	}
	if err := b.ensureNetwork(ctx, node, resources, false); err != nil {
		return backend.CreateResult{}, err
	}
	resources, err = b.discover(ctx, node)
	if err != nil {
		return backend.CreateResult{}, err
	}
	if err := b.api.EnableIPv6(ctx, resources[KindVCN].ID, resources[KindSubnet].ID); err != nil {
		return backend.CreateResult{}, fmt.Errorf("enable OCI IPv6 network: %w", safeError(err))
	}
	resources, err = b.discover(ctx, node)
	if err != nil {
		return backend.CreateResult{}, err
	}
	if err := b.ensureNetwork(ctx, node, resources, true); err != nil {
		return backend.CreateResult{}, err
	}
	resources, err = b.discover(ctx, node)
	if err != nil {
		return backend.CreateResult{}, err
	}
	return b.launch(ctx, node, userData, resources)
}

func (b *Backend) Update(ctx context.Context, node config.Node) error {
	if err := b.validate(node); err != nil {
		return err
	}
	ctx, unlock, err := b.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	resources, err := b.discover(ctx, node)
	if err != nil {
		return err
	}
	if err := b.ensureNetwork(ctx, node, resources, resources[KindVCN].IPv6Enabled); err != nil {
		return err
	}
	resources, err = b.discover(ctx, node)
	if err != nil {
		return err
	}
	if err := b.api.EnableIPv6(ctx, resources[KindVCN].ID, resources[KindSubnet].ID); err != nil {
		return fmt.Errorf("enable OCI IPv6 network: %w", safeError(err))
	}
	resources, err = b.discover(ctx, node)
	if err != nil {
		return err
	}
	if err := b.ensureNetwork(ctx, node, resources, true); err != nil {
		return err
	}
	resources, err = b.discover(ctx, node)
	if err != nil {
		return err
	}
	instance, ok := resources[KindInstance]
	if !ok || !isActiveInstance(instance.State) {
		return nil
	}
	if _, err := b.api.AssignIPv6(ctx, instance.ID); err != nil {
		return fmt.Errorf("assign OCI worker IPv6 address: %w", safeError(err))
	}
	desired := b.spec(KindInstance, node, resources, "")
	if err := validateResourceOwnership(instance, desired); err != nil {
		return err
	}
	if !tagsEqual(instance.Tags, desired.Tags) {
		desired.ID = instance.ID
		desired.Tags = mergeTags(instance.Tags, desired.Tags)
		if _, err := b.api.Update(ctx, desired); err != nil {
			return fmt.Errorf("update OCI instance ownership tags: %w", safeError(err))
		}
	}
	return nil
}

// Delete removes only the worker instance and its boot volume. The network is
// retained for safe retries and explicit future reuse.
func (b *Backend) Delete(ctx context.Context, node config.Node) error {
	if err := b.validate(node); err != nil {
		return err
	}
	ctx, unlock, err := b.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	resources, err := b.discover(ctx, node)
	if err != nil {
		return err
	}
	instance, ok := resources[KindInstance]
	if !ok || !isActiveInstance(instance.State) {
		return nil
	}
	if err := validateResourceOwnership(instance, b.spec(KindInstance, node, resources, "")); err != nil {
		return err
	}
	return b.api.TerminateInstance(ctx, instance.ID, false)
}

func (b *Backend) ReplaceInstance(ctx context.Context, node config.Node, userData string) (backend.CreateResult, error) {
	if err := b.validate(node); err != nil {
		return backend.CreateResult{}, err
	}
	ctx, unlock, err := b.lock(ctx)
	if err != nil {
		return backend.CreateResult{}, err
	}
	defer unlock()
	resources, err := b.discover(ctx, node)
	if err != nil {
		return backend.CreateResult{}, err
	}
	instance, ok := resources[KindInstance]
	if !ok || !isActiveInstance(instance.State) {
		return backend.CreateResult{}, fmt.Errorf("OCI worker %q has no active instance to replace", node.Name)
	}
	want := b.spec(KindInstance, node, resources, "")
	if err := validateResourceOwnership(instance, want); err != nil {
		return backend.CreateResult{}, err
	}
	if err := b.ensureNetwork(ctx, node, resources, resources[KindVCN].IPv6Enabled); err != nil {
		return backend.CreateResult{}, err
	}
	if err := b.api.EnableIPv6(ctx, resources[KindVCN].ID, resources[KindSubnet].ID); err != nil {
		return backend.CreateResult{}, fmt.Errorf("enable OCI IPv6 network: %w", safeError(err))
	}
	resources, err = b.discover(ctx, node)
	if err != nil {
		return backend.CreateResult{}, err
	}
	if err := b.ensureNetwork(ctx, node, resources, true); err != nil {
		return backend.CreateResult{}, err
	}
	resources, err = b.discover(ctx, node)
	if err != nil {
		return backend.CreateResult{}, err
	}
	if err := b.api.TerminateInstance(ctx, instance.ID, false); err != nil {
		return backend.CreateResult{}, fmt.Errorf("terminate old OCI worker and boot volume: %w", err)
	}
	if err := b.waitForInstanceTermination(ctx, node); err != nil {
		return backend.CreateResult{}, err
	}
	resources, err = b.discover(ctx, node)
	if err != nil {
		return backend.CreateResult{}, err
	}
	return b.launch(ctx, node, userData, resources)
}

func (b *Backend) Verify(ctx context.Context, node config.Node) error {
	state, err := b.Inspect(ctx, node)
	if err != nil {
		return err
	}
	if !state.Exists || state.Status != "RUNNING" || state.IPv4 == "" || state.IPv6 == "" {
		return fmt.Errorf("OCI worker %q is not running with public IPv4 and IPv6", node.Name)
	}
	return nil
}

func (b *Backend) desired(ctx context.Context, node config.Node, resources map[Kind]Resource, userData string) ([]Resource, error) {
	compartment := b.credentials.CompartmentOCID
	vcn := b.spec(KindVCN, node, resources, userData)
	if existing, ok := resources[KindVCN]; ok {
		vcn.ID = existing.ID
	}
	imageID, err := b.api.ResolveImage(ctx, node)
	if err != nil {
		return nil, fmt.Errorf("resolve OCI worker image: %w", err)
	}
	availabilityDomain, err := b.api.AvailabilityDomain(ctx, compartment, node.Placement.AvailabilityDomain)
	if err != nil {
		return nil, fmt.Errorf("resolve OCI availability domain: %w", err)
	}
	return []Resource{
		vcn,
		b.spec(KindInternetGateway, node, resources, userData),
		b.spec(KindRouteTable, node, resources, userData),
		b.spec(KindSecurityList, node, resources, userData),
		b.spec(KindSubnet, node, resources, userData),
		b.specWithInstanceFacts(KindInstance, node, resources, userData, vcn.ID, imageID, availabilityDomain),
	}, nil
}

func (b *Backend) spec(kind Kind, node config.Node, resources map[Kind]Resource, userData string) Resource {
	tags := map[string]string{"managed-by": managedBy, "cluster": clusterName, "node": node.Name, "resource": string(kind)}
	base := Resource{Kind: kind, Name: resourceNames[kind], CompartmentID: b.credentials.CompartmentOCID, Tags: tags}
	if existing, ok := resources[kind]; ok {
		base.ID = existing.ID
	}
	vcnID := ""
	if vcn, ok := resources[KindVCN]; ok {
		vcnID = vcn.ID
	}
	switch kind {
	case KindVCN:
		base.CIDRs, base.DNSLabel, base.IPv6Enabled = []string{node.Placement.VCNCIDR}, "homelab", true
	case KindInternetGateway:
		base.VCNID, base.Enabled = vcnID, true
	case KindRouteTable:
		gatewayID := ""
		if gateway, ok := resources[KindInternetGateway]; ok {
			gatewayID = gateway.ID
		}
		base.VCNID = vcnID
		base.Routes = []Route{
			{Destination: "0.0.0.0/0", DestinationType: "CIDR_BLOCK", NetworkEntityID: gatewayID},
			{Destination: "::/0", DestinationType: "CIDR_BLOCK", NetworkEntityID: gatewayID},
		}
	case KindSecurityList:
		base.VCNID = vcnID
		base.Ingress = []Rule{
			{Protocol: "6", Source: "0.0.0.0/0", MinPort: 22, MaxPort: 22, Description: "SSH with public-key authentication"},
			{Protocol: "17", Source: "0.0.0.0/0", MinPort: 51871, MaxPort: 51871, Description: "Cilium WireGuard node encryption"},
			{Protocol: "1", Source: "0.0.0.0/0", ICMPType: 3, ICMPCode: 4, Description: "Path MTU discovery"},
			{Protocol: "6", Source: "::/0", MinPort: 22, MaxPort: 22, Description: "SSH with public-key authentication over IPv6"},
			{Protocol: "17", Source: "::/0", MinPort: 51871, MaxPort: 51871, Description: "Cilium WireGuard node encryption over IPv6"},
			{Protocol: "58", Source: "::/0", ICMPType: 2, ICMPCode: 0, Description: "IPv6 Path MTU discovery"},
		}
		base.Egress = []Rule{
			{Protocol: "all", Destination: "0.0.0.0/0", Description: "Worker outbound IPv4 traffic"},
			{Protocol: "all", Destination: "::/0", Description: "Worker outbound IPv6 traffic"},
		}
	case KindSubnet:
		base.VCNID, base.CIDR, base.IPv6Enabled = vcnID, node.Placement.SubnetCIDR, true
		if table, ok := resources[KindRouteTable]; ok {
			base.RouteTableID = table.ID
		}
		if security, ok := resources[KindSecurityList]; ok {
			base.SecurityListIDs = []string{security.ID}
		}
	case KindInstance:
		base.UserData = userData
	}
	return base
}

func (b *Backend) specWithInstanceFacts(kind Kind, node config.Node, resources map[Kind]Resource, userData, vcnID, imageID, availabilityDomain string) Resource {
	instance := b.spec(kind, node, resources, userData)
	instance.VCNID, instance.ImageID, instance.IPv6Enabled = vcnID, imageID, true
	instance.AvailabilityDomain, instance.Shape = availabilityDomain, node.Placement.ServerType
	instance.OCPUs, instance.MemoryGiB, instance.BootVolumeGiB = node.Resources.CPU, node.Resources.MemoryMiB/1024, node.Storage.DiskGiB
	instance.SSHPublicKey = node.Auth.SSHPublicKey
	if subnet, ok := resources[KindSubnet]; ok {
		instance.SubnetID = subnet.ID
	}
	return instance
}

func (b *Backend) discover(ctx context.Context, node config.Node) (map[Kind]Resource, error) {
	resources := make(map[Kind]Resource)
	for _, kind := range []Kind{KindVCN, KindInternetGateway, KindRouteTable, KindSecurityList, KindSubnet, KindInstance} {
		vcnID := ""
		if vcn, ok := resources[KindVCN]; ok {
			vcnID = vcn.ID
		}
		found, err := b.api.List(ctx, kind, b.credentials.CompartmentOCID, vcnID, resourceNames[kind])
		if err != nil {
			return nil, fmt.Errorf("list OCI %s resources: %w", kind, err)
		}
		if kind == KindInstance {
			active := make([]Resource, 0, len(found))
			for _, candidate := range found {
				if isActiveInstance(candidate.State) {
					active = append(active, candidate)
				}
			}
			found = active
		}
		if len(found) > 1 {
			return nil, fmt.Errorf("multiple OCI %s resources match %q; refusing ambiguous ownership", kind, resourceNames[kind])
		}
		if len(found) == 1 {
			resources[kind] = found[0]
			if kind != KindVCN && kind != KindInstance {
				vcn, hasVCN := resources[KindVCN]
				if !hasVCN {
					return nil, fmt.Errorf("OCI %s %q exists without the expected VCN; refusing adoption", kind, found[0].Name)
				}
				if found[0].VCNID != vcn.ID {
					return nil, fmt.Errorf("OCI %s %q belongs to a different VCN; refusing adoption", kind, found[0].Name)
				}
			}
		}
	}
	return resources, nil
}

func (b *Backend) ensureNetwork(ctx context.Context, node config.Node, resources map[Kind]Resource, ipv6 bool) error {
	for _, kind := range []Kind{KindVCN, KindInternetGateway, KindRouteTable, KindSecurityList, KindSubnet} {
		desired := b.spec(kind, node, resources, "")
		if !ipv6 {
			desired.IPv6Enabled = false
			desired.IPv6CIDR = ""
			if kind == KindRouteTable {
				desired.Routes = []Route{{Destination: "0.0.0.0/0", DestinationType: "CIDR_BLOCK"}}
			}
			if kind == KindSecurityList {
				desired.Ingress = desired.Ingress[:3]
				desired.Egress = desired.Egress[:1]
			}
		}
		if kind == KindRouteTable {
			if gateway, ok := resources[KindInternetGateway]; ok {
				desired.Routes[0].NetworkEntityID = gateway.ID
			}
		}
		if kind == KindSubnet {
			if table, ok := resources[KindRouteTable]; ok {
				desired.RouteTableID = table.ID
			}
			if security, ok := resources[KindSecurityList]; ok {
				desired.SecurityListIDs = []string{security.ID}
			}
		}
		actual, ok := resources[kind]
		if ok {
			if err := validateResourceOwnership(actual, desired); err != nil {
				return err
			}
			if immutableNetworkDrift(actual, desired) {
				return fmt.Errorf("OCI %s %q has incompatible immutable configuration", kind, desired.Name)
			}
		}
		if ok {
			desired.Tags = mergeTags(actual.Tags, desired.Tags)
		}
		desired.ID = actual.ID
		if !ok {
			created, err := b.api.Create(ctx, desired, retryToken(kind, node.Name))
			if err != nil {
				return fmt.Errorf("create OCI %s: %w", kind, safeError(err))
			}
			desired = created
		} else if mutableNetworkDrift(actual, desired) || !tagsEqual(actual.Tags, desired.Tags) {
			updated, err := b.api.Update(ctx, desired)
			if err != nil {
				return fmt.Errorf("update OCI %s: %w", kind, safeError(err))
			}
			desired = updated
		}
		if err := b.waitForAvailable(ctx, kind, desired); err != nil {
			return err
		}
		resources[kind] = desired
	}
	return nil
}

func (b *Backend) launch(ctx context.Context, node config.Node, userData string, resources map[Kind]Resource) (backend.CreateResult, error) {
	if strings.TrimSpace(userData) == "" || !strings.HasPrefix(strings.TrimSpace(userData), "#cloud-config") {
		return backend.CreateResult{}, errors.New("OCI instance creation requires rendered cloud-init")
	}
	desired, err := b.desired(ctx, node, resources, userData)
	if err != nil {
		return backend.CreateResult{}, err
	}
	instanceSpec := desired[len(desired)-1]
	if instanceSpec.SubnetID == "" {
		return backend.CreateResult{}, errors.New("OCI subnet is unavailable for instance launch")
	}
	created, err := b.api.Create(ctx, instanceSpec, retryToken(KindInstance, node.Name+time.Now().UTC().Format(time.RFC3339Nano)))
	if err != nil {
		recoveredInstance, recovered, recoveryErr := b.recoverAmbiguousLaunch(ctx, node, instanceSpec)
		if recoveryErr != nil {
			return backend.CreateResult{}, recoveryErr
		}
		if !recovered {
			return backend.CreateResult{}, fmt.Errorf("launch OCI worker: %w", safeError(err))
		}
		created = recoveredInstance
	}
	deadline := time.Now().Add(20 * time.Minute)
	for time.Now().Before(deadline) {
		instances, listErr := b.api.List(ctx, KindInstance, b.credentials.CompartmentOCID, instanceSpec.VCNID, instanceName)
		if listErr == nil {
			for _, instance := range instances {
				if instance.ID == created.ID && strings.EqualFold(instance.State, "RUNNING") && instance.PublicIPv4 != "" {
					ipv6, assignErr := b.api.AssignIPv6(ctx, instance.ID)
					if assignErr != nil {
						return backend.CreateResult{}, fmt.Errorf("assign OCI worker IPv6 address: %w", safeError(assignErr))
					}
					if ipv6 == "" {
						return backend.CreateResult{}, errors.New("OCI worker is RUNNING but has no assigned IPv6 address")
					}
					return backend.CreateResult{ProviderID: "oci://" + instance.ID, PublicIPv4: instance.PublicIPv4}, nil
				}
				if instance.ID == created.ID && isTerminal(instance.State) {
					return backend.CreateResult{}, fmt.Errorf("OCI worker entered terminal state %s", instance.State)
				}
			}
		}
		select {
		case <-ctx.Done():
			return backend.CreateResult{}, ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
	return backend.CreateResult{}, fmt.Errorf("timed out waiting for OCI worker to become RUNNING with a public IPv4 (creation OCID %s)", created.ID)
}

func (b *Backend) recoverAmbiguousLaunch(ctx context.Context, node config.Node, desired Resource) (Resource, bool, error) {
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		instances, err := b.api.List(ctx, KindInstance, b.credentials.CompartmentOCID, desired.VCNID, desired.Name)
		if err == nil {
			if len(instances) > 1 {
				return Resource{}, false, fmt.Errorf("ambiguous OCI worker launch produced multiple same-name instances")
			}
			if len(instances) == 1 {
				instance := instances[0]
				if err := validateResourceOwnership(instance, desired); err != nil {
					return Resource{}, false, err
				}
				if !isActiveInstance(instance.State) || instanceImmutableDrift(instance, desired) {
					return Resource{}, false, fmt.Errorf("ambiguous OCI worker launch found an instance with incompatible state or configuration")
				}
				return instance, true, nil
			}
		}
		select {
		case <-ctx.Done():
			return Resource{}, false, ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
	return Resource{}, false, nil
}

func (b *Backend) lock(ctx context.Context) (context.Context, func(), error) {
	if b.locker == nil {
		return nil, nil, errors.New("OCI mutation requires a Kubernetes Lease locker")
	}
	return b.locker.Lock(ctx)
}

func (b *Backend) waitForAvailable(ctx context.Context, kind Kind, resource Resource) error {
	if strings.EqualFold(resource.State, "AVAILABLE") || resource.State == "" {
		return nil
	}
	deadline := time.Now().Add(10 * time.Minute)
	for time.Now().Before(deadline) {
		found, err := b.api.List(ctx, kind, b.credentials.CompartmentOCID, resource.VCNID, resource.Name)
		if err == nil {
			for _, current := range found {
				if current.ID != resource.ID {
					continue
				}
				if strings.EqualFold(current.State, "AVAILABLE") {
					return nil
				}
				if isTerminal(current.State) {
					return fmt.Errorf("OCI %s %q entered terminal state %s", kind, resource.Name, current.State)
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
	return fmt.Errorf("timed out waiting for OCI %s %q to become AVAILABLE", kind, resource.Name)
}

func (b *Backend) waitForInstanceTermination(ctx context.Context, node config.Node) error {
	deadline := time.Now().Add(10 * time.Minute)
	for time.Now().Before(deadline) {
		instances, err := b.api.List(ctx, KindInstance, b.credentials.CompartmentOCID, "", node.Name)
		if err == nil {
			active := false
			for _, instance := range instances {
				if isActiveInstance(instance.State) {
					active = true
					break
				}
			}
			if !active {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
	return fmt.Errorf("timed out waiting for OCI worker termination")
}

func (b *Backend) validate(node config.Node) error {
	if node.Provider != config.ProviderOCI {
		return fmt.Errorf("OCI backend cannot manage provider %q", node.Provider)
	}
	if node.Name != instanceName || node.Placement.Location != "eu-frankfurt-1" || node.Placement.ServerType != "VM.Standard.A1.Flex" || node.Placement.AvailabilityDomain != "1" || node.Resources.CPU != 2 || node.Resources.MemoryMiB != 12288 || node.Storage.DiskGiB != 200 || node.Image.Name != "ubuntu-24.04-arm64" || node.Placement.VCNCIDR != "10.72.0.0/16" || node.Placement.SubnetCIDR != "10.72.0.0/24" {
		return errors.New("OCI declaration is outside the configured Always Free A1 envelope")
	}
	if b.api == nil || b.credentials.TenancyOCID == "" || b.credentials.CompartmentOCID != b.credentials.TenancyOCID || b.credentials.UserOCID == "" || b.credentials.Fingerprint == "" || b.credentials.PrivateKey == "" || b.credentials.Region != node.Placement.Location {
		return errors.New("OCI SDK client or root-compartment signing credentials are incomplete")
	}
	return nil
}

func validateResourceOwnership(actual, desired Resource) error {
	owner := actual.Tags["managed-by"]
	if owner != "" && owner != managedBy && owner != legacyManagedBy {
		return fmt.Errorf("OCI %s %q is owned by %q; refusing adoption", actual.Kind, actual.Name, owner)
	}
	if owner == managedBy && (actual.Tags["cluster"] != clusterName || actual.Tags["node"] != desired.Tags["node"] || actual.Tags["resource"] != string(actual.Kind)) {
		return fmt.Errorf("OCI %s %q has conflicting homelabctl ownership tags", actual.Kind, actual.Name)
	}
	if owner == legacyManagedBy && actual.Kind == KindInstance && actual.Tags["homelab-node"] != desired.Tags["node"] {
		return fmt.Errorf("OCI instance %q has conflicting legacy ownership tags", actual.Name)
	}
	if actual.CompartmentID != "" && actual.CompartmentID != desired.CompartmentID {
		return fmt.Errorf("OCI %s %q is outside the configured root compartment", actual.Kind, actual.Name)
	}
	if actual.Name != desired.Name {
		return fmt.Errorf("OCI %s display name %q does not match expected %q", actual.Kind, actual.Name, desired.Name)
	}
	if actual.VCNID != "" && desired.VCNID != "" && actual.VCNID != desired.VCNID {
		return fmt.Errorf("OCI %s %q belongs to a different VCN", actual.Kind, actual.Name)
	}
	return nil
}

func immutableNetworkDrift(actual, desired Resource) bool {
	switch desired.Kind {
	case KindVCN:
		return !reflect.DeepEqual(actual.CIDRs, desired.CIDRs) || actual.DNSLabel != desired.DNSLabel
	case KindInternetGateway:
		return actual.VCNID != "" && desired.VCNID != "" && actual.VCNID != desired.VCNID
	case KindRouteTable, KindSecurityList:
		return actual.VCNID != "" && desired.VCNID != "" && actual.VCNID != desired.VCNID
	case KindSubnet:
		return actual.CIDR != desired.CIDR || actual.ProhibitPublicIP != desired.ProhibitPublicIP || actual.VCNID != "" && desired.VCNID != "" && actual.VCNID != desired.VCNID
	}
	return false
}

func mutableNetworkDrift(actual, desired Resource) bool {
	switch desired.Kind {
	case KindVCN:
		return desired.IPv6Enabled && !actual.IPv6Enabled
	case KindInternetGateway:
		return actual.Enabled != desired.Enabled
	case KindRouteTable:
		return !reflect.DeepEqual(actual.Routes, desired.Routes)
	case KindSecurityList:
		return !reflect.DeepEqual(actual.Ingress, desired.Ingress) || !reflect.DeepEqual(actual.Egress, desired.Egress)
	case KindSubnet:
		return desired.IPv6Enabled && !actual.IPv6Enabled || actual.RouteTableID != desired.RouteTableID || !reflect.DeepEqual(actual.SecurityListIDs, desired.SecurityListIDs) || actual.ProhibitPublicIP != desired.ProhibitPublicIP
	}
	return false
}

func instanceImmutableDrift(actual, desired Resource) bool {
	return actual.Shape != desired.Shape || actual.OCPUs != desired.OCPUs || actual.MemoryGiB != desired.MemoryGiB || actual.BootVolumeGiB != desired.BootVolumeGiB || actual.AvailabilityDomain != desired.AvailabilityDomain || actual.ImageID != desired.ImageID || actual.SubnetID != desired.SubnetID
}

func tagsEqual(actual, desired map[string]string) bool {
	for key, value := range desired {
		if actual[key] != value {
			return false
		}
	}
	return true
}

func mergeTags(existing, desired map[string]string) map[string]string {
	merged := make(map[string]string, len(existing)+len(desired))
	for key, value := range existing {
		merged[key] = value
	}
	for key, value := range desired {
		merged[key] = value
	}
	return merged
}

func isActiveInstance(state string) bool {
	switch strings.ToUpper(state) {
	case "PROVISIONING", "STARTING", "RUNNING", "STOPPING", "STOPPED", "RESTARTING", "MOVING":
		return true
	default:
		return false
	}
}

func isTerminal(state string) bool {
	switch strings.ToUpper(state) {
	case "TERMINATING", "TERMINATED", "FAILED":
		return true
	default:
		return false
	}
}

func retryToken(kind Kind, key string) string {
	if kind != KindInstance {
		return fmt.Sprintf("homelabctl-%s-%s", kind, key)
	}
	var nonce [16]byte
	if _, err := cryptorand.Read(nonce[:]); err != nil {
		return fmt.Sprintf("homelabctl-%s-%d", kind, time.Now().UnixNano())
	}
	return fmt.Sprintf("homelabctl-%s-%s-%s", kind, key, hex.EncodeToString(nonce[:]))
}

func safeError(err error) error {
	if err == nil {
		return nil
	}
	var serviceErr common.ServiceError
	if errors.As(err, &serviceErr) {
		operation := "unknown"
		if rich, ok := err.(interface{ GetOperationName() string }); ok && rich.GetOperationName() != "" {
			operation = rich.GetOperationName()
		}
		return fmt.Errorf("OCI service error code=%s operation=%s", serviceErr.GetCode(), operation)
	}
	return fmt.Errorf("OCI request failed (%T); provider diagnostics were withheld", err)
}

var _ backend.Backend = (*Backend)(nil)
var _ backend.Planner = (*Backend)(nil)
var _ backend.InstanceReplacer = (*Backend)(nil)
