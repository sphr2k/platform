package hcloud_test

import (
	"context"
	hcloudapi "github.com/hetznercloud/hcloud-go/v2/hcloud"
	hcloudbackend "github.com/sphr2k/platform/projects/homelabctl/internal/backend/hcloud"
	"net"
	"testing"
)

type cleanupAPI struct {
	fakeAPI
	deletedIPs, deletedFirewalls int
}

func (f *cleanupAPI) DeletePrimaryIP(context.Context, *hcloudapi.PrimaryIP) error {
	f.deletedIPs++
	f.primaryIP = nil
	return nil
}
func (f *cleanupAPI) DeleteFirewall(context.Context, *hcloudapi.Firewall) error {
	f.deletedFirewalls++
	f.firewall = nil
	return nil
}

func TestCleanupAfterServerAlreadyDeleted(t *testing.T) {
	n := hcloudNode()
	n.Placement.Firewall = n.Name
	n.Placement.PrimaryIPv4 = "203.0.113.10"
	api := &cleanupAPI{fakeAPI: fakeAPI{primaryIP: &hcloudapi.PrimaryIP{ID: 2, IP: net.ParseIP(n.Placement.PrimaryIPv4)}, firewall: &hcloudapi.Firewall{ID: 3, Name: n.Name}}}
	b := hcloudbackend.New(api)
	plan, err := b.CleanupResources(context.Background(), n, true)
	if err != nil || len(plan) != 2 || api.deletedIPs != 0 || api.deletedFirewalls != 0 {
		t.Fatalf("plan=%v err=%v", plan, err)
	}
	if _, err := b.CleanupResources(context.Background(), n, false); err != nil {
		t.Fatal(err)
	}
	if api.deletedIPs != 1 || api.deletedFirewalls != 1 {
		t.Fatal("resources retained")
	}
	plan, err = b.CleanupResources(context.Background(), n, true)
	if err != nil || len(plan) != 0 {
		t.Fatalf("retry=%v %v", plan, err)
	}
}

func TestCleanupRefusesSharedResourcesBeforeAnyDeletion(t *testing.T) {
	for _, scenario := range []string{"assigned-ip", "shared-firewall", "selector", "foreign-label", "foreign-server"} {
		t.Run(scenario, func(t *testing.T) {
			n := hcloudNode()
			n.Placement.Firewall = n.Name
			n.Placement.PrimaryIPv4 = "203.0.113.10"
			api := &cleanupAPI{fakeAPI: fakeAPI{primaryIP: &hcloudapi.PrimaryIP{ID: 2, IP: net.ParseIP(n.Placement.PrimaryIPv4)}, firewall: &hcloudapi.Firewall{ID: 3, Name: n.Name}}}
			switch scenario {
			case "assigned-ip":
				api.primaryIP.AssigneeID = 999
			case "shared-firewall":
				n.Placement.Firewall = "shared"
			case "selector":
				api.firewall.AppliedTo = []hcloudapi.FirewallResource{{Type: hcloudapi.FirewallResourceTypeLabelSelector}}
			case "foreign-label":
				api.firewall.Labels = map[string]string{"homelab.sphr2k.io/managed-by": "someone-else"}
			case "foreign-server":
				api.firewall.AppliedTo = []hcloudapi.FirewallResource{{Type: hcloudapi.FirewallResourceTypeServer, Server: &hcloudapi.FirewallResourceServer{ID: 999}}}
			}
			if _, err := hcloudbackend.New(api).CleanupResources(context.Background(), n, false); err == nil {
				t.Fatal("unsafe cleanup accepted")
			}
			if api.deletedIPs != 0 || api.deletedFirewalls != 0 {
				t.Fatal("partial deletion before validation")
			}
		})
	}
}
