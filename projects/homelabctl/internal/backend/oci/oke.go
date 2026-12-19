package oci

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	ce "github.com/oracle/oci-go-sdk/v65/containerengine"
	"github.com/oracle/oci-go-sdk/v65/core"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

type OKE struct {
	*SDK
	engine ce.ContainerEngineClient
}

func NewOKE(credentials Credentials) (*OKE, error) {
	sdk, err := NewSDK(credentials)
	if err != nil {
		return nil, err
	}
	var passphrase *string
	if credentials.PrivateKeyPassword != "" {
		passphrase = &credentials.PrivateKeyPassword
	}
	provider := common.NewRawConfigurationProvider(credentials.TenancyOCID, credentials.UserOCID, credentials.Region, credentials.Fingerprint, credentials.PrivateKey, passphrase)
	engine, err := ce.NewContainerEngineClientWithConfigurationProvider(provider)
	if err != nil {
		return nil, fmt.Errorf("configure OKE client: %w", safeError(err))
	}
	return &OKE{SDK: sdk, engine: engine}, nil
}

// EnsureControlPlane creates a separate OKE network and resumes an existing
// owned cluster instead of creating another cluster after a command timeout.
func (o *OKE) EnsureControlPlane(ctx context.Context, target config.TargetConfig, log func(string, ...any)) (ce.Cluster, error) {
	if target.OCI == nil || target.OCI.Name == "" || target.OCI.VCNCIDR == "" || target.OCI.SubnetCIDR == "" {
		return ce.Cluster{}, fmt.Errorf("target needs OCI name, vcnCIDR and subnetCIDR")
	}
	name := target.OCI.Name
	tags := map[string]string{"managed-by": managedBy, "cluster": clusterName, "control-plane": name}
	base := Resource{Name: name, CompartmentID: o.compartment, Tags: tags}
	vcn := base
	vcn.Kind, vcn.DNSLabel, vcn.CIDRs = KindVCN, "homelaboke", []string{target.OCI.VCNCIDR}
	vcn, err := o.ensureNetwork(ctx, vcn)
	if err != nil {
		return ce.Cluster{}, err
	}
	if target.OCI.OmitSearchDomain {
		if err := o.ensureNoSearchDomain(ctx, vcn.ID); err != nil {
			return ce.Cluster{}, err
		}
	}
	base.VCNID = vcn.ID
	gateway := base
	gateway.Kind, gateway.Enabled = KindInternetGateway, true
	gateway, err = o.ensureNetwork(ctx, gateway)
	if err != nil {
		return ce.Cluster{}, err
	}
	routes := base
	routes.Kind = KindRouteTable
	routes.Routes = []Route{{Destination: "0.0.0.0/0", DestinationType: "CIDR_BLOCK", NetworkEntityID: gateway.ID}}
	routes, err = o.ensureNetwork(ctx, routes)
	if err != nil {
		return ce.Cluster{}, err
	}
	security := base
	security.Kind = KindSecurityList
	security.Egress = []Rule{{Protocol: "all", Destination: "0.0.0.0/0"}}
	security.Ingress = []Rule{{Protocol: "all", Source: target.OCI.VCNCIDR}}
	for _, port := range []int{22, 6443} {
		security.Ingress = append(security.Ingress, Rule{Protocol: "6", Source: "0.0.0.0/0", MinPort: port, MaxPort: port})
	}
	security, err = o.ensureNetwork(ctx, security)
	if err != nil {
		return ce.Cluster{}, err
	}
	subnet := base
	subnet.Kind, subnet.CIDR = KindSubnet, target.OCI.SubnetCIDR
	subnet.RouteTableID, subnet.SecurityListIDs = routes.ID, []string{security.ID}
	subnet, err = o.ensureNetwork(ctx, subnet)
	if err != nil {
		return ce.Cluster{}, err
	}
	clusters, err := o.engine.ListClusters(ctx, ce.ListClustersRequest{CompartmentId: ptr(o.compartment), Name: ptr(name)})
	if err != nil {
		return ce.Cluster{}, safeError(err)
	}
	var clusterID string
	for _, candidate := range clusters.Items {
		if candidate.LifecycleState == ce.ClusterLifecycleStateDeleted {
			continue
		}
		if clusterID != "" || candidate.FreeformTags["control-plane"] != name || candidate.FreeformTags["managed-by"] != managedBy {
			return ce.Cluster{}, fmt.Errorf("OKE cluster name %q is ambiguous or not owned by homelabctl", name)
		}
		clusterID = value(candidate.Id)
	}
	if clusterID == "" {
		log("creating OKE Basic cluster %s", name)
		_, err = o.engine.CreateCluster(ctx, ce.CreateClusterRequest{OpcRetryToken: ptr("homelabctl-oke-" + name), CreateClusterDetails: ce.CreateClusterDetails{
			Name: ptr(name), CompartmentId: ptr(o.compartment), VcnId: ptr(vcn.ID), KubernetesVersion: ptr("v" + strings.TrimPrefix(target.KubernetesVersion, "v")),
			Type: ce.ClusterTypeBasicCluster, FreeformTags: tags,
			EndpointConfig:           &ce.CreateClusterEndpointConfigDetails{SubnetId: ptr(subnet.ID), IsPublicIpEnabled: ptr(true)},
			ClusterPodNetworkOptions: []ce.ClusterPodNetworkOptionDetails{ce.FlannelOverlayClusterPodNetworkOptionDetails{}},
			Options:                  &ce.ClusterCreateOptions{KubernetesNetworkConfig: &ce.KubernetesNetworkConfig{PodsCidr: ptr(target.ClusterNetwork.Pods), ServicesCidr: ptr(target.ClusterNetwork.Services)}},
		}})
		if err != nil {
			return ce.Cluster{}, fmt.Errorf("create OKE cluster: %w", safeError(err))
		}
	}
	for {
		if clusterID == "" {
			found, listErr := o.engine.ListClusters(ctx, ce.ListClustersRequest{CompartmentId: ptr(o.compartment), Name: ptr(name)})
			if listErr != nil {
				return ce.Cluster{}, safeError(listErr)
			}
			for _, item := range found.Items {
				if item.LifecycleState != ce.ClusterLifecycleStateDeleted {
					clusterID = value(item.Id)
				}
			}
		}
		if clusterID != "" {
			current, getErr := o.engine.GetCluster(ctx, ce.GetClusterRequest{ClusterId: ptr(clusterID)})
			if getErr != nil {
				return ce.Cluster{}, safeError(getErr)
			}
			log("OKE cluster %s: %s", name, current.Cluster.LifecycleState)
			switch current.Cluster.LifecycleState {
			case ce.ClusterLifecycleStateActive:
				return current.Cluster, nil
			case ce.ClusterLifecycleStateFailed, ce.ClusterLifecycleStateDeleting, ce.ClusterLifecycleStateDeleted:
				return ce.Cluster{}, fmt.Errorf("OKE cluster %s is %s", name, current.Cluster.LifecycleState)
			}
		}
		select {
		case <-ctx.Done():
			return ce.Cluster{}, ctx.Err()
		case <-time.After(20 * time.Second):
		}
	}
}

func (o *OKE) ensureNoSearchDomain(ctx context.Context, vcnID string) error {
	vcn, err := o.network.GetVcn(ctx, core.GetVcnRequest{VcnId: ptr(vcnID)})
	if err != nil {
		return fmt.Errorf("read OKE VCN DHCP reference: %w", safeError(err))
	}
	dhcpID := value(vcn.Vcn.DefaultDhcpOptionsId)
	if dhcpID == "" {
		return fmt.Errorf("OKE VCN has no default DHCP options")
	}
	dhcp, err := o.network.GetDhcpOptions(ctx, core.GetDhcpOptionsRequest{DhcpId: ptr(dhcpID)})
	if err != nil {
		return fmt.Errorf("read OKE DHCP options: %w", safeError(err))
	}
	if value(dhcp.DhcpOptions.VcnId) != vcnID {
		return fmt.Errorf("OKE DHCP options belong to another VCN")
	}
	if len(dhcp.DhcpOptions.Options) == 1 {
		if dns, ok := dhcp.DhcpOptions.Options[0].(core.DhcpDnsOption); ok && dns.ServerType == core.DhcpDnsOptionServerTypeVcnlocalplusinternet {
			return nil
		}
	}
	if len(dhcp.DhcpOptions.Options) != 2 {
		return fmt.Errorf("OKE DHCP options contain unexpected entries; refusing replacement")
	}
	var dnsFound, searchFound bool
	for _, option := range dhcp.DhcpOptions.Options {
		switch item := option.(type) {
		case core.DhcpDnsOption:
			dnsFound = item.ServerType == core.DhcpDnsOptionServerTypeVcnlocalplusinternet
		case core.DhcpSearchDomainOption:
			searchFound = len(item.SearchDomainNames) == 1 && item.SearchDomainNames[0] == "homelaboke.oraclevcn.com"
		}
	}
	if !dnsFound || !searchFound {
		return fmt.Errorf("OKE DHCP options differ from Oracle defaults; refusing replacement")
	}
	_, err = o.network.UpdateDhcpOptions(ctx, core.UpdateDhcpOptionsRequest{
		DhcpId: ptr(dhcpID), IfMatch: dhcp.Etag,
		UpdateDhcpDetails: core.UpdateDhcpDetails{Options: []core.DhcpOption{core.DhcpDnsOption{ServerType: core.DhcpDnsOptionServerTypeVcnlocalplusinternet}}},
	})
	if err != nil {
		return fmt.Errorf("remove OKE DHCP search domain: %w", safeError(err))
	}
	return nil
}

func (o *OKE) ensureNetwork(ctx context.Context, desired Resource) (Resource, error) {
	items, err := o.List(ctx, desired.Kind, desired.CompartmentID, desired.VCNID, desired.Name)
	if err != nil {
		return Resource{}, safeError(err)
	}
	var existing *Resource
	for _, item := range items {
		if item.State == "TERMINATED" {
			continue
		}
		if existing != nil || item.Tags["managed-by"] != managedBy || item.Tags["control-plane"] != desired.Name {
			return Resource{}, fmt.Errorf("OKE %s name %q is ambiguous or not owned by homelabctl", desired.Kind, desired.Name)
		}
		copy := item
		existing = &copy
	}
	if existing == nil {
		created, createErr := o.Create(ctx, desired, retryToken(desired.Kind, desired.Name))
		if createErr != nil {
			return Resource{}, fmt.Errorf("create OKE %s: %w", desired.Kind, safeError(createErr))
		}
		return created, nil
	}
	if desired.Kind == KindVCN && !containsString(existing.CIDRs, desired.CIDRs[0]) || desired.Kind == KindSubnet && existing.CIDR != desired.CIDR {
		return Resource{}, fmt.Errorf("OKE %s CIDR differs from configuration", desired.Kind)
	}
	if desired.Kind == KindRouteTable {
		for _, route := range existing.Routes {
			if strings.HasPrefix(route.NetworkEntityID, "ocid1.privateip.") {
				desired.Routes = append(desired.Routes, route)
			}
		}
	}
	desired.ID = existing.ID
	updated, err := o.Update(ctx, desired)
	if err != nil {
		return Resource{}, fmt.Errorf("update OKE %s: %w", desired.Kind, safeError(err))
	}
	return updated, nil
}
