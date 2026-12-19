package oci

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/core"
	"github.com/oracle/oci-go-sdk/v65/identity"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

type SDK struct {
	network     core.VirtualNetworkClient
	compute     core.ComputeClient
	block       core.BlockstorageClient
	identity    identity.IdentityClient
	compartment string
}

func NewSDK(credentials Credentials) (*SDK, error) {
	var passphrase *string
	if credentials.PrivateKeyPassword != "" {
		passphrase = &credentials.PrivateKeyPassword
	}
	provider := common.NewRawConfigurationProvider(credentials.TenancyOCID, credentials.UserOCID, credentials.Region, credentials.Fingerprint, credentials.PrivateKey, passphrase)
	network, err := core.NewVirtualNetworkClientWithConfigurationProvider(provider)
	if err != nil {
		return nil, errors.New("configure OCI virtual network client")
	}
	compute, err := core.NewComputeClientWithConfigurationProvider(provider)
	if err != nil {
		return nil, errors.New("configure OCI compute client")
	}
	block, err := core.NewBlockstorageClientWithConfigurationProvider(provider)
	if err != nil {
		return nil, errors.New("configure OCI block storage client")
	}
	identityClient, err := identity.NewIdentityClientWithConfigurationProvider(provider)
	if err != nil {
		return nil, errors.New("configure OCI identity client")
	}
	return &SDK{network: network, compute: compute, block: block, identity: identityClient, compartment: credentials.CompartmentOCID}, nil
}

func (s *SDK) List(ctx context.Context, kind Kind, compartment, vcnID, name string) ([]Resource, error) {
	if compartment == "" {
		compartment = s.compartment
	}
	var resources []Resource
	var page *string
	for {
		var next *string
		switch kind {
		case KindVCN:
			response, err := s.network.ListVcns(ctx, core.ListVcnsRequest{CompartmentId: ptr(compartment), DisplayName: ptr(name), Page: page})
			if err != nil {
				return nil, err
			}
			for _, item := range response.Items {
				resources = append(resources, vcnResource(item))
			}
			next = response.OpcNextPage
		case KindInternetGateway:
			response, err := s.network.ListInternetGateways(ctx, core.ListInternetGatewaysRequest{CompartmentId: ptr(compartment), VcnId: optional(vcnID), DisplayName: ptr(name), Page: page})
			if err != nil {
				return nil, err
			}
			for _, item := range response.Items {
				resources = append(resources, gatewayResource(item))
			}
			next = response.OpcNextPage
		case KindRouteTable:
			response, err := s.network.ListRouteTables(ctx, core.ListRouteTablesRequest{CompartmentId: ptr(compartment), VcnId: optional(vcnID), DisplayName: ptr(name), Page: page})
			if err != nil {
				return nil, err
			}
			for _, item := range response.Items {
				resources = append(resources, routeTableResource(item))
			}
			next = response.OpcNextPage
		case KindSecurityList:
			response, err := s.network.ListSecurityLists(ctx, core.ListSecurityListsRequest{CompartmentId: ptr(compartment), VcnId: optional(vcnID), DisplayName: ptr(name), Page: page})
			if err != nil {
				return nil, err
			}
			for _, item := range response.Items {
				resources = append(resources, securityListResource(item))
			}
			next = response.OpcNextPage
		case KindSubnet:
			response, err := s.network.ListSubnets(ctx, core.ListSubnetsRequest{CompartmentId: ptr(compartment), VcnId: optional(vcnID), DisplayName: ptr(name), Page: page})
			if err != nil {
				return nil, err
			}
			for _, item := range response.Items {
				resources = append(resources, subnetResource(item))
			}
			next = response.OpcNextPage
		case KindInstance:
			response, err := s.compute.ListInstances(ctx, core.ListInstancesRequest{CompartmentId: ptr(compartment), DisplayName: ptr(name), Page: page})
			if err != nil {
				return nil, err
			}
			for _, item := range response.Items {
				resource := instanceResource(item)
				if isActiveInstance(resource.State) {
					resource, err = s.hydrateInstance(ctx, compartment, resource)
					if err != nil {
						return nil, err
					}
				}
				resources = append(resources, resource)
			}
			next = response.OpcNextPage
		default:
			return nil, fmt.Errorf("unsupported OCI resource kind %q", kind)
		}
		if next == nil || *next == "" {
			break
		}
		page = next
	}
	return resources, nil
}

func (s *SDK) Create(ctx context.Context, desired Resource, retryToken string) (Resource, error) {
	var id string
	switch desired.Kind {
	case KindVCN:
		response, err := s.network.CreateVcn(ctx, core.CreateVcnRequest{CreateVcnDetails: core.CreateVcnDetails{
			CompartmentId: ptr(desired.CompartmentID), CidrBlocks: desired.CIDRs, DisplayName: ptr(desired.Name), DnsLabel: ptr(desired.DNSLabel), FreeformTags: desired.Tags,
		}, OpcRetryToken: ptr(retryToken)})
		if err != nil {
			return Resource{}, err
		}
		return vcnResource(response.Vcn), nil
	case KindInternetGateway:
		response, err := s.network.CreateInternetGateway(ctx, core.CreateInternetGatewayRequest{CreateInternetGatewayDetails: core.CreateInternetGatewayDetails{
			CompartmentId: ptr(desired.CompartmentID), VcnId: ptr(desired.VCNID), DisplayName: ptr(desired.Name), IsEnabled: ptr(desired.Enabled), FreeformTags: desired.Tags,
		}, OpcRetryToken: ptr(retryToken)})
		if err != nil {
			return Resource{}, err
		}
		return gatewayResource(response.InternetGateway), nil
	case KindRouteTable:
		response, err := s.network.CreateRouteTable(ctx, core.CreateRouteTableRequest{CreateRouteTableDetails: core.CreateRouteTableDetails{
			CompartmentId: ptr(desired.CompartmentID), VcnId: ptr(desired.VCNID), DisplayName: ptr(desired.Name), RouteRules: toSDKRoutes(desired.Routes), FreeformTags: desired.Tags,
		}, OpcRetryToken: ptr(retryToken)})
		if err != nil {
			return Resource{}, err
		}
		return routeTableResource(response.RouteTable), nil
	case KindSecurityList:
		response, err := s.network.CreateSecurityList(ctx, core.CreateSecurityListRequest{CreateSecurityListDetails: core.CreateSecurityListDetails{
			CompartmentId: ptr(desired.CompartmentID), VcnId: ptr(desired.VCNID), DisplayName: ptr(desired.Name), IngressSecurityRules: toIngress(desired.Ingress), EgressSecurityRules: toEgress(desired.Egress), FreeformTags: desired.Tags,
		}, OpcRetryToken: ptr(retryToken)})
		if err != nil {
			return Resource{}, err
		}
		return securityListResource(response.SecurityList), nil
	case KindSubnet:
		response, err := s.network.CreateSubnet(ctx, core.CreateSubnetRequest{CreateSubnetDetails: core.CreateSubnetDetails{
			CompartmentId: ptr(desired.CompartmentID), VcnId: ptr(desired.VCNID), CidrBlock: ptr(desired.CIDR), DisplayName: ptr(desired.Name), DnsLabel: ptr("worker"),
			RouteTableId: optional(desired.RouteTableID), SecurityListIds: desired.SecurityListIDs, ProhibitPublicIpOnVnic: ptr(desired.ProhibitPublicIP), FreeformTags: desired.Tags,
		}, OpcRetryToken: ptr(retryToken)})
		if err != nil {
			return Resource{}, err
		}
		return subnetResource(response.Subnet), nil
	case KindInstance:
		details := core.LaunchInstanceDetails{
			AvailabilityDomain: ptr(desired.AvailabilityDomain), CompartmentId: ptr(desired.CompartmentID), DisplayName: ptr(desired.Name), Shape: ptr(desired.Shape),
			ShapeConfig:       &core.LaunchInstanceShapeConfigDetails{Ocpus: ptr(float32(desired.OCPUs)), MemoryInGBs: ptr(float32(desired.MemoryGiB))},
			CreateVnicDetails: &core.CreateVnicDetails{SubnetId: ptr(desired.SubnetID), AssignPublicIp: ptr(true), AssignIpv6Ip: ptr(true)},
			SourceDetails:     core.InstanceSourceViaImageDetails{ImageId: ptr(desired.ImageID), BootVolumeSizeInGBs: ptr(int64(desired.BootVolumeGiB))},
			Metadata:          map[string]string{"ssh_authorized_keys": desired.SSHPublicKey, "user_data": base64String(desired.UserData)}, FreeformTags: desired.Tags,
		}
		response, err := s.compute.LaunchInstance(ctx, core.LaunchInstanceRequest{LaunchInstanceDetails: details, OpcRetryToken: ptr(retryToken)})
		if err != nil {
			return Resource{}, err
		}
		id = value(response.Instance.Id)
		return Resource{Kind: KindInstance, ID: id, Name: value(response.Instance.DisplayName), State: string(response.Instance.LifecycleState), CompartmentID: value(response.Instance.CompartmentId), Shape: value(response.Instance.Shape), Tags: response.Instance.FreeformTags}, nil
	default:
		return Resource{}, fmt.Errorf("unsupported OCI resource kind %q", desired.Kind)
	}
}

func (s *SDK) Update(ctx context.Context, desired Resource) (Resource, error) {
	switch desired.Kind {
	case KindVCN:
		response, err := s.network.UpdateVcn(ctx, core.UpdateVcnRequest{VcnId: ptr(desired.ID), UpdateVcnDetails: core.UpdateVcnDetails{FreeformTags: desired.Tags, DisplayName: ptr(desired.Name)}})
		if err != nil {
			return Resource{}, err
		}
		return vcnResource(response.Vcn), nil
	case KindInternetGateway:
		response, err := s.network.UpdateInternetGateway(ctx, core.UpdateInternetGatewayRequest{IgId: ptr(desired.ID), UpdateInternetGatewayDetails: core.UpdateInternetGatewayDetails{IsEnabled: ptr(desired.Enabled), FreeformTags: desired.Tags, DisplayName: ptr(desired.Name)}})
		if err != nil {
			return Resource{}, err
		}
		return gatewayResource(response.InternetGateway), nil
	case KindRouteTable:
		response, err := s.network.UpdateRouteTable(ctx, core.UpdateRouteTableRequest{RtId: ptr(desired.ID), UpdateRouteTableDetails: core.UpdateRouteTableDetails{RouteRules: toSDKRoutes(desired.Routes), FreeformTags: desired.Tags, DisplayName: ptr(desired.Name)}})
		if err != nil {
			return Resource{}, err
		}
		return routeTableResource(response.RouteTable), nil
	case KindSecurityList:
		response, err := s.network.UpdateSecurityList(ctx, core.UpdateSecurityListRequest{SecurityListId: ptr(desired.ID), UpdateSecurityListDetails: core.UpdateSecurityListDetails{IngressSecurityRules: toIngress(desired.Ingress), EgressSecurityRules: toEgress(desired.Egress), FreeformTags: desired.Tags, DisplayName: ptr(desired.Name)}})
		if err != nil {
			return Resource{}, err
		}
		return securityListResource(response.SecurityList), nil
	case KindSubnet:
		response, err := s.network.UpdateSubnet(ctx, core.UpdateSubnetRequest{SubnetId: ptr(desired.ID), UpdateSubnetDetails: core.UpdateSubnetDetails{RouteTableId: optional(desired.RouteTableID), SecurityListIds: desired.SecurityListIDs, FreeformTags: desired.Tags, DisplayName: ptr(desired.Name)}})
		if err != nil {
			return Resource{}, err
		}
		return subnetResource(response.Subnet), nil
	case KindInstance:
		response, err := s.compute.UpdateInstance(ctx, core.UpdateInstanceRequest{InstanceId: ptr(desired.ID), UpdateInstanceDetails: core.UpdateInstanceDetails{FreeformTags: desired.Tags}})
		if err != nil {
			return Resource{}, err
		}
		return instanceResource(response.Instance), nil
	default:
		return Resource{}, fmt.Errorf("unsupported OCI resource kind %q", desired.Kind)
	}
}

// EnableIPv6 adds Oracle's allocated /56 to the VCN and the first /64 to the
// existing worker subnet. It is idempotent and waits for each control-plane
// operation to become visible before returning.
func (s *SDK) EnableIPv6(ctx context.Context, vcnID, subnetID string) error {
	vcn, err := s.network.GetVcn(ctx, core.GetVcnRequest{VcnId: ptr(vcnID)})
	if err != nil {
		return err
	}
	if len(vcn.Vcn.Ipv6CidrBlocks) == 0 {
		if _, err := s.network.AddIpv6VcnCidr(ctx, core.AddIpv6VcnCidrRequest{VcnId: ptr(vcnID)}); err != nil {
			return err
		}
		vcn, err = s.waitForVcnIPv6(ctx, vcnID)
		if err != nil {
			return err
		}
	}
	if len(vcn.Vcn.Ipv6CidrBlocks) == 0 {
		return errors.New("OCI VCN IPv6 prefix was not allocated")
	}
	prefix, err := netip.ParsePrefix(vcn.Vcn.Ipv6CidrBlocks[0])
	if err != nil {
		return errors.New("OCI VCN returned an invalid IPv6 prefix")
	}
	if !prefix.Addr().Is6() || prefix.Bits() > 64 {
		return fmt.Errorf("OCI VCN IPv6 prefix %q cannot provide a /64 subnet", vcn.Vcn.Ipv6CidrBlocks[0])
	}
	subnetPrefix := netip.PrefixFrom(prefix.Masked().Addr(), 64).Masked().String()
	subnet, err := s.network.GetSubnet(ctx, core.GetSubnetRequest{SubnetId: ptr(subnetID)})
	if err != nil {
		return err
	}
	if !containsString(subnet.Subnet.Ipv6CidrBlocks, subnetPrefix) {
		if _, err := s.network.AddIpv6SubnetCidr(ctx, core.AddIpv6SubnetCidrRequest{
			SubnetId: ptr(subnetID), AddSubnetIpv6CidrDetails: core.AddSubnetIpv6CidrDetails{Ipv6CidrBlock: ptr(subnetPrefix)},
		}); err != nil {
			return err
		}
		if err := s.waitForSubnetIPv6(ctx, subnetID, subnetPrefix); err != nil {
			return err
		}
	}
	return nil
}

func (s *SDK) AssignIPv6(ctx context.Context, instanceID string) (string, error) {
	attachments, err := s.compute.ListVnicAttachments(ctx, core.ListVnicAttachmentsRequest{CompartmentId: ptr(s.compartment), InstanceId: ptr(instanceID)})
	if err != nil {
		return "", err
	}
	for _, attachment := range attachments.Items {
		if !strings.EqualFold(string(attachment.LifecycleState), "ATTACHED") || attachment.VnicId == nil {
			continue
		}
		vnicID := value(attachment.VnicId)
		items, err := s.listVNICIPv6(ctx, vnicID)
		if err != nil {
			return "", err
		}
		for _, item := range items {
			if item.LifecycleState == core.Ipv6LifecycleStateAvailable && item.IpAddress != nil && *item.IpAddress != "" {
				return *item.IpAddress, nil
			}
		}
		created, err := s.network.CreateIpv6(ctx, core.CreateIpv6Request{CreateIpv6Details: core.CreateIpv6Details{
			VnicId: ptr(vnicID), DisplayName: ptr(instanceName), Lifetime: core.CreateIpv6DetailsLifetimeEphemeral,
		}, OpcRetryToken: ptr(retryToken(KindInstance, instanceID+"-ipv6"))})
		if err != nil {
			items, listErr := s.listVNICIPv6(ctx, vnicID)
			if listErr == nil {
				for _, item := range items {
					if item.LifecycleState == core.Ipv6LifecycleStateAvailable && item.IpAddress != nil && *item.IpAddress != "" {
						return *item.IpAddress, nil
					}
				}
			}
			return "", err
		}
		if created.Ipv6.IpAddress == nil {
			return "", errors.New("OCI IPv6 assignment returned no address")
		}
		return *created.Ipv6.IpAddress, nil
	}
	return "", errors.New("OCI worker has no attached VNIC")
}

func (s *SDK) waitForVcnIPv6(ctx context.Context, id string) (core.GetVcnResponse, error) {
	deadline := time.NewTimer(2 * time.Minute)
	ticker := time.NewTicker(time.Second)
	defer deadline.Stop()
	defer ticker.Stop()
	for {
		response, err := s.network.GetVcn(ctx, core.GetVcnRequest{VcnId: ptr(id)})
		if err != nil {
			return core.GetVcnResponse{}, err
		}
		if len(response.Vcn.Ipv6CidrBlocks) > 0 {
			return response, nil
		}
		select {
		case <-ctx.Done():
			return core.GetVcnResponse{}, ctx.Err()
		case <-deadline.C:
			return core.GetVcnResponse{}, errors.New("timed out waiting for OCI VCN IPv6 prefix")
		case <-ticker.C:
		}
	}
}

func (s *SDK) waitForSubnetIPv6(ctx context.Context, id, prefix string) error {
	deadline := time.NewTimer(2 * time.Minute)
	ticker := time.NewTicker(time.Second)
	defer deadline.Stop()
	defer ticker.Stop()
	for {
		response, err := s.network.GetSubnet(ctx, core.GetSubnetRequest{SubnetId: ptr(id)})
		if err != nil {
			return err
		}
		if containsString(response.Subnet.Ipv6CidrBlocks, prefix) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("timed out waiting for OCI subnet IPv6 prefix")
		case <-ticker.C:
		}
	}
}

func (s *SDK) listVNICIPv6(ctx context.Context, vnicID string) ([]core.Ipv6, error) {
	var items []core.Ipv6
	var page *string
	for {
		response, err := s.network.ListIpv6s(ctx, core.ListIpv6sRequest{VnicId: ptr(vnicID), Page: page})
		if err != nil {
			return nil, err
		}
		items = append(items, response.Items...)
		if response.OpcNextPage == nil || *response.OpcNextPage == "" {
			return items, nil
		}
		page = response.OpcNextPage
	}
}

func containsString(values []string, target string) bool {
	targetPrefix, targetErr := netip.ParsePrefix(target)
	for _, value := range values {
		if value == target {
			return true
		}
		valuePrefix, valueErr := netip.ParsePrefix(value)
		if targetErr == nil && valueErr == nil && valuePrefix.Bits() == targetPrefix.Bits() && valuePrefix.Masked() == targetPrefix.Masked() {
			return true
		}
	}
	return false
}

func (s *SDK) ResolveImage(ctx context.Context, node config.Node) (string, error) {
	var page *string
	var images []core.Image
	for {
		response, err := s.compute.ListImages(ctx, core.ListImagesRequest{
			CompartmentId: ptr(s.compartment), OperatingSystem: ptr("Canonical Ubuntu"), OperatingSystemVersion: ptr("24.04"), Shape: ptr(node.Placement.ServerType), Page: page,
			SortBy: core.ListImagesSortByTimecreated, SortOrder: core.ListImagesSortOrderDesc,
		})
		if err != nil {
			return "", err
		}
		images = append(images, response.Items...)
		if response.OpcNextPage == nil || *response.OpcNextPage == "" {
			break
		}
		page = response.OpcNextPage
	}
	if len(images) == 0 {
		return "", errors.New("no Ubuntu 24.04 image is compatible with the declared shape")
	}
	return value(images[0].Id), nil
}

func (s *SDK) AvailabilityDomain(ctx context.Context, compartment, number string) (string, error) {
	response, err := s.identity.ListAvailabilityDomains(ctx, identity.ListAvailabilityDomainsRequest{CompartmentId: ptr(compartment)})
	if err != nil {
		return "", err
	}
	for _, domain := range response.Items {
		name := value(domain.Name)
		if strings.HasSuffix(name, "-AD-"+number) {
			return name, nil
		}
	}
	return "", fmt.Errorf("availability domain %s is not available in configured region", number)
}

func (s *SDK) TerminateInstance(ctx context.Context, id string, preserveBootVolume bool) error {
	_, err := s.compute.TerminateInstance(ctx, core.TerminateInstanceRequest{InstanceId: ptr(id), PreserveBootVolume: ptr(preserveBootVolume), PreserveDataVolumesCreatedAtLaunch: ptr(false)})
	return err
}

func (s *SDK) hydrateInstance(ctx context.Context, compartment string, instance Resource) (Resource, error) {
	attachments, err := s.compute.ListVnicAttachments(ctx, core.ListVnicAttachmentsRequest{CompartmentId: ptr(compartment), InstanceId: ptr(instance.ID)})
	if err != nil {
		return Resource{}, err
	}
	for _, attachment := range attachments.Items {
		if !strings.EqualFold(string(attachment.LifecycleState), "ATTACHED") || attachment.VnicId == nil {
			continue
		}
		vnic, err := s.network.GetVnic(ctx, core.GetVnicRequest{VnicId: attachment.VnicId})
		if err != nil {
			return Resource{}, err
		}
		instance.SubnetID = value(vnic.Vnic.SubnetId)
		instance.VNICID = value(attachment.VnicId)
		instance.PublicIPv4 = value(vnic.Vnic.PublicIp)
		addresses, err := s.listVNICIPv6(ctx, instance.VNICID)
		if err != nil {
			return Resource{}, err
		}
		for _, address := range addresses {
			if address.LifecycleState == core.Ipv6LifecycleStateAvailable {
				instance.IPv6 = value(address.IpAddress)
				break
			}
		}
		if instance.SubnetID != "" {
			subnet, err := s.network.GetSubnet(ctx, core.GetSubnetRequest{SubnetId: ptr(instance.SubnetID)})
			if err != nil {
				return Resource{}, err
			}
			instance.VCNID = value(subnet.Subnet.VcnId)
		}
		break
	}
	if instance.AvailabilityDomain != "" {
		attachments, err := s.compute.ListBootVolumeAttachments(ctx, core.ListBootVolumeAttachmentsRequest{
			AvailabilityDomain: ptr(instance.AvailabilityDomain), CompartmentId: ptr(compartment), InstanceId: ptr(instance.ID),
		})
		if err != nil {
			return Resource{}, err
		}
		for _, attachment := range attachments.Items {
			if !strings.EqualFold(string(attachment.LifecycleState), "ATTACHED") {
				continue
			}
			volume, err := s.block.GetBootVolume(ctx, core.GetBootVolumeRequest{BootVolumeId: attachment.BootVolumeId})
			if err != nil {
				return Resource{}, err
			}
			instance.BootVolumeGiB = int(value(volume.BootVolume.SizeInGBs))
			break
		}
	}
	return instance, nil
}

func vcnResource(item core.Vcn) Resource {
	return Resource{Kind: KindVCN, ID: value(item.Id), Name: value(item.DisplayName), CompartmentID: value(item.CompartmentId), State: string(item.LifecycleState), CIDRs: item.CidrBlocks, IPv6CIDRs: item.Ipv6CidrBlocks, IPv6Enabled: len(item.Ipv6CidrBlocks) > 0, DNSLabel: value(item.DnsLabel), Tags: item.FreeformTags}
}
func gatewayResource(item core.InternetGateway) Resource {
	return Resource{Kind: KindInternetGateway, ID: value(item.Id), Name: value(item.DisplayName), CompartmentID: value(item.CompartmentId), VCNID: value(item.VcnId), State: string(item.LifecycleState), Enabled: value(item.IsEnabled), Tags: item.FreeformTags}
}
func routeTableResource(item core.RouteTable) Resource {
	return Resource{Kind: KindRouteTable, ID: value(item.Id), Name: value(item.DisplayName), CompartmentID: value(item.CompartmentId), VCNID: value(item.VcnId), State: string(item.LifecycleState), Routes: fromSDKRoutes(item.RouteRules), Tags: item.FreeformTags}
}
func securityListResource(item core.SecurityList) Resource {
	return Resource{Kind: KindSecurityList, ID: value(item.Id), Name: value(item.DisplayName), CompartmentID: value(item.CompartmentId), VCNID: value(item.VcnId), State: string(item.LifecycleState), Ingress: fromIngress(item.IngressSecurityRules), Egress: fromEgress(item.EgressSecurityRules), Tags: item.FreeformTags}
}
func subnetResource(item core.Subnet) Resource {
	ipv6CIDR := ""
	if len(item.Ipv6CidrBlocks) > 0 {
		ipv6CIDR = item.Ipv6CidrBlocks[0]
	}
	return Resource{Kind: KindSubnet, ID: value(item.Id), Name: value(item.DisplayName), CompartmentID: value(item.CompartmentId), VCNID: value(item.VcnId), State: string(item.LifecycleState), CIDR: value(item.CidrBlock), IPv6CIDR: ipv6CIDR, IPv6Enabled: ipv6CIDR != "", RouteTableID: value(item.RouteTableId), SecurityListIDs: item.SecurityListIds, ProhibitPublicIP: value(item.ProhibitPublicIpOnVnic), Tags: item.FreeformTags}
}
func instanceResource(item core.Instance) Resource {
	resource := Resource{Kind: KindInstance, ID: value(item.Id), Name: value(item.DisplayName), CompartmentID: value(item.CompartmentId), State: string(item.LifecycleState), AvailabilityDomain: value(item.AvailabilityDomain), Shape: value(item.Shape), Tags: item.FreeformTags}
	if item.ShapeConfig != nil {
		resource.OCPUs, resource.MemoryGiB = int(value(item.ShapeConfig.Ocpus)), int(value(item.ShapeConfig.MemoryInGBs))
	}
	if source, ok := item.SourceDetails.(core.InstanceSourceViaImageDetails); ok {
		resource.ImageID = value(source.ImageId)
		resource.BootVolumeGiB = int(value(source.BootVolumeSizeInGBs))
	}
	if source, ok := item.SourceDetails.(*core.InstanceSourceViaImageDetails); ok && source != nil {
		resource.ImageID = value(source.ImageId)
		resource.BootVolumeGiB = int(value(source.BootVolumeSizeInGBs))
	}
	return resource
}

func toSDKRoutes(rules []Route) []core.RouteRule {
	result := make([]core.RouteRule, 0, len(rules))
	for _, rule := range rules {
		result = append(result, core.RouteRule{Destination: ptr(rule.Destination), DestinationType: core.RouteRuleDestinationTypeEnum(rule.DestinationType), NetworkEntityId: ptr(rule.NetworkEntityID)})
	}
	return result
}
func fromSDKRoutes(rules []core.RouteRule) []Route {
	result := make([]Route, 0, len(rules))
	for _, rule := range rules {
		result = append(result, Route{Destination: value(rule.Destination), DestinationType: string(rule.DestinationType), NetworkEntityID: value(rule.NetworkEntityId)})
	}
	return result
}
func toIngress(rules []Rule) []core.IngressSecurityRule {
	result := make([]core.IngressSecurityRule, 0, len(rules))
	for _, rule := range rules {
		entry := core.IngressSecurityRule{Protocol: ptr(rule.Protocol), Source: ptr(rule.Source), Description: optional(rule.Description)}
		switch rule.Protocol {
		case "6":
			entry.TcpOptions = &core.TcpOptions{DestinationPortRange: &core.PortRange{Min: ptr(rule.MinPort), Max: ptr(rule.MaxPort)}}
		case "17":
			entry.UdpOptions = &core.UdpOptions{DestinationPortRange: &core.PortRange{Min: ptr(rule.MinPort), Max: ptr(rule.MaxPort)}}
		case "1", "58":
			if rule.ICMPType >= 0 {
				entry.IcmpOptions = &core.IcmpOptions{Type: ptr(rule.ICMPType)}
				if rule.ICMPCode >= 0 {
					entry.IcmpOptions.Code = ptr(rule.ICMPCode)
				}
			}
		}
		result = append(result, entry)
	}
	return result
}
func fromIngress(rules []core.IngressSecurityRule) []Rule {
	result := make([]Rule, 0, len(rules))
	for _, rule := range rules {
		entry := Rule{Protocol: value(rule.Protocol), Source: value(rule.Source), Description: value(rule.Description)}
		if entry.Protocol == "1" || entry.Protocol == "58" {
			entry.ICMPType, entry.ICMPCode = -1, -1
		}
		if rule.TcpOptions != nil && rule.TcpOptions.DestinationPortRange != nil {
			entry.MinPort, entry.MaxPort = int(value(rule.TcpOptions.DestinationPortRange.Min)), int(value(rule.TcpOptions.DestinationPortRange.Max))
		}
		if rule.UdpOptions != nil && rule.UdpOptions.DestinationPortRange != nil {
			entry.MinPort, entry.MaxPort = int(value(rule.UdpOptions.DestinationPortRange.Min)), int(value(rule.UdpOptions.DestinationPortRange.Max))
		}
		if rule.IcmpOptions != nil {
			entry.ICMPType = value(rule.IcmpOptions.Type)
			if rule.IcmpOptions.Code != nil {
				entry.ICMPCode = value(rule.IcmpOptions.Code)
			}
		}
		result = append(result, entry)
	}
	return result
}
func toEgress(rules []Rule) []core.EgressSecurityRule {
	result := make([]core.EgressSecurityRule, 0, len(rules))
	for _, rule := range rules {
		result = append(result, core.EgressSecurityRule{Protocol: ptr(rule.Protocol), Destination: ptr(rule.Destination), Description: optional(rule.Description)})
	}
	return result
}
func fromEgress(rules []core.EgressSecurityRule) []Rule {
	result := make([]Rule, 0, len(rules))
	for _, rule := range rules {
		result = append(result, Rule{Protocol: value(rule.Protocol), Destination: value(rule.Destination), Description: value(rule.Description)})
	}
	return result
}

func ptr[T any](value T) *T { return &value }
func optional(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}
func value[T any](value *T) T {
	if value == nil {
		var zero T
		return zero
	}
	return *value
}
func base64String(value string) string { return base64.StdEncoding.EncodeToString([]byte(value)) }

var _ API = (*SDK)(nil)
