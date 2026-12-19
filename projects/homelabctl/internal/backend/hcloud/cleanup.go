package hcloud

import (
	"context"
	"fmt"
	"strconv"
	"time"

	hcloudapi "github.com/hetznercloud/hcloud-go/v2/hcloud"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

// CleanupResources removes only declared node-exclusive resources. Delete remains
// the instance-only operation used by replacement.
func (b *Backend) CleanupResources(ctx context.Context, node config.Node, dryRun bool) ([]string, error) {
	server, _, err := b.api.GetServer(ctx, node.Name)
	if err != nil {
		return nil, err
	}
	var serverID int64
	if server != nil {
		if server.Labels["homelab.sphr2k.io/managed-by"] != managedBy {
			return nil, fmt.Errorf("server %q is not owned by %s", node.Name, managedBy)
		}
		serverID = server.ID
		if !dryRun {
			return nil, fmt.Errorf("server %q still exists; retry after deletion", node.Name)
		}
	}
	var ips []*hcloudapi.PrimaryIP
	var details []string
	for _, address := range []string{node.Placement.PrimaryIPv4, node.Placement.PrimaryIPv6} {
		if address == "" {
			continue
		}
		ip, err := b.api.GetPrimaryIPByIP(ctx, address)
		if err != nil {
			return nil, err
		}
		if ip == nil {
			continue
		}
		if ip.AssigneeID != 0 && ip.AssigneeID != serverID {
			return nil, fmt.Errorf("primary IP %s is assigned to another server", address)
		}
		if owner := ip.Labels["homelab.sphr2k.io/managed-by"]; owner != "" && owner != managedBy {
			return nil, fmt.Errorf("primary IP %s has foreign ownership", address)
		}
		ips = append(ips, ip)
		details = append(details, "primary-ip/"+strconv.FormatInt(ip.ID, 10))
	}
	name := node.Placement.Firewall
	if name == "" {
		name = node.Name
	}
	firewall, err := b.api.GetFirewall(ctx, name)
	if err != nil {
		return nil, err
	}
	if firewall != nil {
		if name != node.Name {
			return nil, fmt.Errorf("firewall %q is not node-exclusive (expected %q)", name, node.Name)
		}
		if owner := firewall.Labels["homelab.sphr2k.io/managed-by"]; owner != "" && owner != managedBy {
			return nil, fmt.Errorf("firewall %q has foreign ownership", name)
		}
		for _, target := range firewall.AppliedTo {
			if target.Type != hcloudapi.FirewallResourceTypeServer || target.Server == nil || target.Server.ID != serverID {
				return nil, fmt.Errorf("firewall %q is used by another server or selector", name)
			}
		}
		details = append(details, "firewall/"+strconv.FormatInt(firewall.ID, 10))
	}
	if dryRun {
		return details, nil
	}
	api, ok := b.api.(interface {
		DeletePrimaryIP(context.Context, *hcloudapi.PrimaryIP) error
		DeleteFirewall(context.Context, *hcloudapi.Firewall) error
	})
	if !ok {
		return nil, fmt.Errorf("HCloud API does not support resource cleanup")
	}
	for _, ip := range ips {
		if err := api.DeletePrimaryIP(ctx, ip); err != nil {
			return nil, fmt.Errorf("delete primary IP %d: %w", ip.ID, err)
		}
	}
	if firewall != nil {
		if err := api.DeleteFirewall(ctx, firewall); err != nil {
			return nil, fmt.Errorf("delete firewall %q: %w", name, err)
		}
	}
	return details, nil
}

func (a *clientAPI) DeletePrimaryIP(ctx context.Context, ip *hcloudapi.PrimaryIP) error {
	_, err := a.client.PrimaryIP.Delete(ctx, ip)
	return err
}
func (a *clientAPI) DeleteFirewall(ctx context.Context, firewall *hcloudapi.Firewall) error {
	_, err := a.client.Firewall.Delete(ctx, firewall)
	return err
}

// WaitAbsent fences the old host before deleting stale pods or identities.
func (b *Backend) WaitAbsent(ctx context.Context, node config.Node) error {
	for {
		server, _, err := b.api.GetServer(ctx, node.Name)
		if err != nil {
			return err
		}
		if server == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
