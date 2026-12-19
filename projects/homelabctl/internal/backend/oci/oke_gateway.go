package oci

import (
	"context"
	"fmt"

	ce "github.com/oracle/oci-go-sdk/v65/containerengine"
	"github.com/oracle/oci-go-sdk/v65/core"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

// EnsureFabrikGateway routes control-plane traffic to the external mesh through
// the managed worker. Fabrik owns the routes from that host to its peers.
func (o *OKE) EnsureFabrikGateway(ctx context.Context, cluster ce.Cluster, pool ce.NodePool, target config.TargetConfig) error {
	if target.Fabrik == nil {
		return nil
	}
	if len(pool.Nodes) != 1 {
		return fmt.Errorf("Fabrik gateway requires one native OKE worker")
	}
	attachments, err := o.compute.ListVnicAttachments(ctx, core.ListVnicAttachmentsRequest{CompartmentId: ptr(o.compartment), InstanceId: pool.Nodes[0].Id})
	if err != nil {
		return safeError(err)
	}
	var gatewayID string
	for _, attachment := range attachments.Items {
		if attachment.LifecycleState != core.VnicAttachmentLifecycleStateAttached {
			continue
		}
		vnic, err := o.network.GetVnic(ctx, core.GetVnicRequest{VnicId: attachment.VnicId})
		if err != nil {
			return safeError(err)
		}
		if vnic.IsPrimary == nil || !*vnic.IsPrimary {
			continue
		}
		if vnic.SkipSourceDestCheck == nil || !*vnic.SkipSourceDestCheck {
			if _, err = o.network.UpdateVnic(ctx, core.UpdateVnicRequest{VnicId: vnic.Id, UpdateVnicDetails: core.UpdateVnicDetails{SkipSourceDestCheck: ptr(true)}}); err != nil {
				return safeError(err)
			}
		}
		ips, err := o.network.ListPrivateIps(ctx, core.ListPrivateIpsRequest{VnicId: vnic.Id})
		if err != nil {
			return safeError(err)
		}
		for _, ip := range ips.Items {
			if value(ip.IpAddress) == value(pool.Nodes[0].PrivateIp) {
				gatewayID = value(ip.Id)
			}
		}
	}
	if gatewayID == "" {
		return fmt.Errorf("native OKE gateway private IP not found")
	}
	subnet, err := o.network.GetSubnet(ctx, core.GetSubnetRequest{SubnetId: cluster.EndpointConfig.SubnetId})
	if err != nil {
		return safeError(err)
	}
	table, err := o.network.GetRouteTable(ctx, core.GetRouteTableRequest{RtId: subnet.RouteTableId})
	if err != nil {
		return safeError(err)
	}
	routes := fabrikGatewayRoutes(table.RouteRules, []string{target.Fabrik.AddressPool, target.ClusterNetwork.Pods}, gatewayID)
	_, err = o.network.UpdateRouteTable(ctx, core.UpdateRouteTableRequest{RtId: table.Id, IfMatch: table.Etag, UpdateRouteTableDetails: core.UpdateRouteTableDetails{RouteRules: routes}})
	return safeError(err)
}

func fabrikGatewayRoutes(existing []core.RouteRule, prefixes []string, gatewayID string) []core.RouteRule {
	var routes []core.RouteRule
	for _, route := range existing {
		owned := false
		for _, prefix := range prefixes {
			if value(route.Destination) == prefix {
				owned = true
			}
		}
		if !owned {
			routes = append(routes, route)
		}
	}
	for _, prefix := range prefixes {
		routes = append(routes, core.RouteRule{Destination: ptr(prefix), DestinationType: core.RouteRuleDestinationTypeCidrBlock, NetworkEntityId: ptr(gatewayID), Description: ptr("Fabrik via native OKE worker")})
	}
	return routes
}
