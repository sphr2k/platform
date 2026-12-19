package hcloud_test

import (
	"context"
	"net"
	"testing"
	"time"

	hcloudapi "github.com/hetznercloud/hcloud-go/v2/hcloud"
	hcloudbackend "github.com/sphr2k/platform/projects/homelabctl/internal/backend/hcloud"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

type fakeAPI struct {
	server                *hcloudapi.Server
	firewall              *hcloudapi.Firewall
	sshKey                *hcloudapi.SSHKey
	createServerOpt       hcloudapi.ServerCreateOpts
	createSSHKeyCalls     int
	setFirewallRulesCalls int
	deleteCalls           int
	primaryIP             *hcloudapi.PrimaryIP
	createStatus          hcloudapi.ServerStatus
	gets                  int
}

func (f *fakeAPI) GetServer(context.Context, string) (*hcloudapi.Server, *hcloudapi.Response, error) {
	f.gets++
	if f.server != nil && f.server.Status == hcloudapi.ServerStatusInitializing && f.gets >= 3 {
		f.server.Status = hcloudapi.ServerStatusRunning
	}
	return f.server, nil, nil
}

func (f *fakeAPI) CreateServer(_ context.Context, opts hcloudapi.ServerCreateOpts) (*hcloudapi.ServerCreateResult, *hcloudapi.Response, error) {
	f.createServerOpt = opts
	ip := net.ParseIP("203.0.113.10")
	if opts.PublicNet != nil && opts.PublicNet.IPv4 != nil && opts.PublicNet.IPv4.IP != nil {
		ip = opts.PublicNet.IPv4.IP
	}
	status := f.createStatus
	if status == "" {
		status = hcloudapi.ServerStatusRunning
	}
	f.server = &hcloudapi.Server{ID: 42, Name: opts.Name, Status: status, PublicNet: hcloudapi.ServerPublicNet{IPv4: hcloudapi.ServerPublicNetIPv4{IP: ip}}}
	return &hcloudapi.ServerCreateResult{Server: f.server}, nil, nil
}

func (f *fakeAPI) DeleteServer(context.Context, *hcloudapi.Server) error {
	f.deleteCalls++
	f.server = nil
	return nil
}

func (f *fakeAPI) GetImage(context.Context, string) (*hcloudapi.Image, error) {
	return &hcloudapi.Image{ID: 1, Name: "ubuntu-24.04"}, nil
}

func (f *fakeAPI) GetServerType(context.Context, string) (*hcloudapi.ServerType, error) {
	return &hcloudapi.ServerType{ID: 2, Name: "cx33"}, nil
}

func (f *fakeAPI) GetLocation(context.Context, string) (*hcloudapi.Location, error) {
	return &hcloudapi.Location{ID: 3, Name: "nbg1"}, nil
}

func (f *fakeAPI) GetSSHKey(context.Context, string) (*hcloudapi.SSHKey, error) {
	if f.sshKey != nil && f.sshKey.Name == "cloud-1" {
		return f.sshKey, nil
	}
	return nil, nil
}

func (f *fakeAPI) GetSSHKeyByFingerprint(context.Context, string) (*hcloudapi.SSHKey, error) {
	return f.sshKey, nil
}

func (f *fakeAPI) CreateSSHKey(_ context.Context, name, publicKey string) (*hcloudapi.SSHKey, error) {
	f.createSSHKeyCalls++
	f.sshKey = &hcloudapi.SSHKey{ID: 4, Name: name, PublicKey: publicKey}
	return f.sshKey, nil
}

func (f *fakeAPI) GetFirewall(context.Context, string) (*hcloudapi.Firewall, error) {
	return f.firewall, nil
}

func (f *fakeAPI) GetPrimaryIPByIP(_ context.Context, ip string) (*hcloudapi.PrimaryIP, error) {
	if f.primaryIP != nil && f.primaryIP.IP.String() == ip {
		return f.primaryIP, nil
	}
	return nil, nil
}

func (f *fakeAPI) DisablePrimaryIPAutoDelete(_ context.Context, ip *hcloudapi.PrimaryIP) error {
	ip.AutoDelete = false
	if f.primaryIP != nil {
		f.primaryIP.AutoDelete = false
	}
	return nil
}

func (f *fakeAPI) CreateFirewall(_ context.Context, opts hcloudapi.FirewallCreateOpts) (*hcloudapi.Firewall, error) {
	f.firewall = &hcloudapi.Firewall{ID: 6, Name: opts.Name, Rules: opts.Rules}
	return f.firewall, nil
}

func (f *fakeAPI) SetFirewallRules(_ context.Context, firewall *hcloudapi.Firewall, rules []hcloudapi.FirewallRule) error {
	f.setFirewallRulesCalls++
	firewall.Rules = rules
	return nil
}

func hcloudNode() config.Node {
	return config.Node{
		Name:      "cloud-1",
		Provider:  config.ProviderHCloud,
		Lifecycle: config.LifecycleCattle,
		Auth:      config.Auth{SSHPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ/S7dOGoEj/S9HGgdtTiQLfifE+RgVMxMkw0roHW+90 test"},
		Placement: config.Placement{
			Location:   "nbg1",
			ServerType: "cx33",
			Firewall:   "homelab-ingress",
			InboundRules: []config.InboundRule{
				{Protocol: "tcp", Port: "22", SourceCIDRs: []string{"198.51.100.10/32"}, Description: "SSH"},
				{Protocol: "udp", Port: "51871", SourceCIDRs: []string{"0.0.0.0/0", "::/0"}, Description: "Cilium WireGuard"},
				{Protocol: "tcp", Port: "80", SourceCIDRs: []string{"0.0.0.0/0", "::/0"}, Description: "HTTP ingress"},
				{Protocol: "tcp", Port: "443", SourceCIDRs: []string{"0.0.0.0/0", "::/0"}, Description: "HTTPS ingress"},
				{Protocol: "udp", Port: "443", SourceCIDRs: []string{"0.0.0.0/0", "::/0"}, Description: "Hysteria2 cloud ingress"},
				{Protocol: "udp", Port: "8443", SourceCIDRs: []string{"0.0.0.0/0", "::/0"}, Description: "Hysteria2 home ingress"},
			},
		},
		Image:  config.Image{Name: "ubuntu-24.04"},
		Labels: map[string]string{"role": "cloud-worker"},
	}
}

func TestCreateReusesSSHKeyWithSameFingerprintAndDifferentName(t *testing.T) {
	node := hcloudNode()
	api := &fakeAPI{sshKey: &hcloudapi.SSHKey{ID: 44, Name: "shared", PublicKey: node.Auth.SSHPublicKey}}
	backend := hcloudbackend.New(api)

	_, err := backend.Create(context.Background(), node, "#cloud-config\n")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if api.createSSHKeyCalls != 0 {
		t.Fatalf("CreateSSHKey calls = %d, want 0", api.createSSHKeyCalls)
	}
	if got := api.createServerOpt.SSHKeys[0]; got.ID != 44 {
		t.Fatalf("server SSH key = %#v, want reused key", got)
	}
}

func TestCreateUsesProviderAllocatedIPv4(t *testing.T) {
	api := &fakeAPI{}
	backend := hcloudbackend.New(api)
	node := hcloudNode()

	_, err := backend.Create(context.Background(), node, "#cloud-config\n")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	opts := api.createServerOpt
	if opts.Name != node.Name || opts.ServerType.Name != "cx33" || opts.Image.Name != "ubuntu-24.04" || opts.Location.Name != "nbg1" {
		t.Fatalf("Create options = %#v", opts)
	}
	if opts.PublicNet == nil || !opts.PublicNet.EnableIPv4 || opts.PublicNet.IPv4 != nil || opts.PublicNet.EnableIPv6 {
		t.Fatalf("PublicNet = %#v", opts.PublicNet)
	}
	if len(opts.Firewalls) != 1 || opts.Firewalls[0].Firewall.ID != api.firewall.ID {
		t.Fatalf("Firewalls = %#v", opts.Firewalls)
	}
	if len(opts.SSHKeys) != 1 || opts.SSHKeys[0].ID != api.sshKey.ID {
		t.Fatalf("SSHKeys = %#v", opts.SSHKeys)
	}
	if opts.UserData != "#cloud-config\n" {
		t.Fatalf("UserData = %q", opts.UserData)
	}
	if opts.Labels["homelab.sphr2k.io/managed-by"] != "node-bootstrap" || opts.Labels["homelab.sphr2k.io/lifecycle"] != "cattle" || opts.Labels["role"] != "cloud-worker" {
		t.Fatalf("Labels = %#v", opts.Labels)
	}

	wantRules := map[string]bool{
		"tcp/22": false, "tcp/80": false, "tcp/443": false,
		"udp/443": false, "udp/8443": false, "udp/51871": false,
	}
	for _, rule := range api.firewall.Rules {
		if rule.Port != nil {
			wantRules[string(rule.Protocol)+"/"+*rule.Port] = true
		}
	}
	for rule, found := range wantRules {
		if !found {
			t.Errorf("firewall rule %s missing", rule)
		}
	}
}

func TestUpdateReconcilesExistingFirewallRules(t *testing.T) {
	node := hcloudNode()
	node.Placement.InboundRules = append(node.Placement.InboundRules,
		config.InboundRule{Protocol: "tcp", Port: "50222", SourceCIDRs: []string{"0.0.0.0/0", "::/0"}, Description: "Codex workstation SSH"},
	)
	api := &fakeAPI{firewall: &hcloudapi.Firewall{
		ID:     6,
		Name:   node.Placement.Firewall,
		Labels: map[string]string{"homelab.sphr2k.io/managed-by": "node-bootstrap"},
		Rules:  mustFirewallRules(t, hcloudNode().Placement.InboundRules),
	}}

	if err := hcloudbackend.New(api).Update(context.Background(), node); err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if api.setFirewallRulesCalls != 1 {
		t.Fatalf("SetFirewallRules calls = %d, want 1", api.setFirewallRulesCalls)
	}
	want := mustFirewallRules(t, node.Placement.InboundRules)
	if !firewallRulesEqual(api.firewall.Rules, want) {
		t.Fatalf("firewall rules = %#v, want %#v", api.firewall.Rules, want)
	}
}

func TestInspectReportsFirewallDrift(t *testing.T) {
	node := hcloudNode()
	api := &fakeAPI{
		server: &hcloudapi.Server{
			ID:        42,
			Name:      node.Name,
			Status:    hcloudapi.ServerStatusRunning,
			PublicNet: hcloudapi.ServerPublicNet{IPv4: hcloudapi.ServerPublicNetIPv4{IP: net.ParseIP("203.0.113.10")}},
		},
		firewall: &hcloudapi.Firewall{ID: 6, Name: node.Placement.Firewall, Rules: mustFirewallRules(t, node.Placement.InboundRules[:1])},
	}

	state, err := hcloudbackend.New(api).Inspect(context.Background(), node)
	if err != nil {
		t.Fatalf("Inspect() error = %v", err)
	}
	if !state.FirewallDrift {
		t.Fatal("FirewallDrift = false, want true")
	}
}

func mustFirewallRules(t *testing.T, declarations []config.InboundRule) []hcloudapi.FirewallRule {
	t.Helper()
	rules := make([]hcloudapi.FirewallRule, 0, len(declarations))
	for _, declaration := range declarations {
		sources := make([]net.IPNet, 0, len(declaration.SourceCIDRs))
		for _, value := range declaration.SourceCIDRs {
			_, network, err := net.ParseCIDR(value)
			if err != nil {
				t.Fatal(err)
			}
			sources = append(sources, *network)
		}
		port := declaration.Port
		description := declaration.Description
		rules = append(rules, hcloudapi.FirewallRule{
			Direction:   hcloudapi.FirewallRuleDirectionIn,
			Protocol:    hcloudapi.FirewallRuleProtocol(declaration.Protocol),
			Port:        &port,
			SourceIPs:   sources,
			Description: &description,
		})
	}
	return rules
}

func firewallRulesEqual(got, want []hcloudapi.FirewallRule) bool {
	if len(got) != len(want) {
		return false
	}
	for index := range got {
		if got[index].Direction != want[index].Direction || got[index].Protocol != want[index].Protocol || *got[index].Port != *want[index].Port || *got[index].Description != *want[index].Description || len(got[index].SourceIPs) != len(want[index].SourceIPs) {
			return false
		}
		for sourceIndex := range got[index].SourceIPs {
			if got[index].SourceIPs[sourceIndex].String() != want[index].SourceIPs[sourceIndex].String() {
				return false
			}
		}
	}
	return true
}

func TestCreateWaitsForInitializingServer(t *testing.T) {
	api := &fakeAPI{createStatus: hcloudapi.ServerStatusInitializing}
	backend := hcloudbackend.New(api)
	if _, err := backend.Create(context.Background(), hcloudNode(), "#cloud-config\n"); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if api.server == nil || api.server.Status != hcloudapi.ServerStatusRunning {
		t.Fatalf("server = %#v", api.server)
	}
	if api.gets < 3 {
		t.Fatalf("gets = %d, want poll through initializing", api.gets)
	}
}

func TestCreateAttachesDeclaredPrimaryIPv4(t *testing.T) {
	api := &fakeAPI{primaryIP: &hcloudapi.PrimaryIP{ID: 9, IP: net.ParseIP("178.104.183.96"), AutoDelete: true}}
	backend := hcloudbackend.New(api)
	node := hcloudNode()
	node.Placement.PrimaryIPv4 = "178.104.183.96"

	got, err := backend.Create(context.Background(), node, "#cloud-config\n")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if api.createServerOpt.PublicNet == nil || api.createServerOpt.PublicNet.IPv4 == nil || api.createServerOpt.PublicNet.IPv4.ID != 9 {
		t.Fatalf("PublicNet = %#v", api.createServerOpt.PublicNet)
	}
	if api.primaryIP.AutoDelete {
		t.Fatal("primary IP auto-delete still enabled")
	}
	if got.PublicIPv4 != "178.104.183.96" {
		t.Fatalf("PublicIPv4 = %q", got.PublicIPv4)
	}
}

func TestCreateAttachesDeclaredPrimaryIPv6(t *testing.T) {
	api := &fakeAPI{primaryIP: &hcloudapi.PrimaryIP{ID: 10, IP: net.ParseIP("2a01:4f8:c015:a61e::1"), Type: hcloudapi.PrimaryIPTypeIPv6, AutoDelete: true}}
	backend := hcloudbackend.New(api)
	node := hcloudNode()
	node.Placement.PrimaryIPv6 = "2a01:4f8:c015:a61e::1"

	if _, err := backend.Create(context.Background(), node, "#cloud-config\n"); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if api.createServerOpt.PublicNet == nil || api.createServerOpt.PublicNet.IPv6 == nil || api.createServerOpt.PublicNet.IPv6.ID != 10 {
		t.Fatalf("PublicNet = %#v", api.createServerOpt.PublicNet)
	}
	if api.primaryIP.AutoDelete {
		t.Fatal("primary IPv6 auto-delete still enabled")
	}
}

func TestInspectAndDeleteOnlyServer(t *testing.T) {
	api := &fakeAPI{
		server: &hcloudapi.Server{
			ID: 42, Name: "cloud-1", Status: hcloudapi.ServerStatusRunning,
			Created: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
			Locked:  false, RescueEnabled: false,
			ServerType: &hcloudapi.ServerType{Name: "cx33"},
			Location:   &hcloudapi.Location{Name: "nbg1"},
			Image:      &hcloudapi.Image{Name: "ubuntu-24.04"},
			Labels:     map[string]string{"homelab.sphr2k.io/managed-by": "node-bootstrap"},
			PublicNet:  hcloudapi.ServerPublicNet{IPv4: hcloudapi.ServerPublicNetIPv4{IP: net.ParseIP("203.0.113.10")}},
		},
		firewall: &hcloudapi.Firewall{ID: 6},
	}
	backend := hcloudbackend.New(api)
	node := hcloudNode()

	state, err := backend.Inspect(context.Background(), node)
	if err != nil {
		t.Fatalf("Inspect() error = %v", err)
	}
	if !state.Exists || state.ID != "42" || state.IPv4 != "203.0.113.10" || state.Status != string(hcloudapi.ServerStatusRunning) {
		t.Fatalf("state = %#v", state)
	}
	if state.Type != "cx33" || state.Location != "nbg1" || state.Image != "ubuntu-24.04" || state.Created != "2026-01-02T03:04:05Z" {
		t.Fatalf("inspect extras = %#v", state)
	}
	if err := backend.Delete(context.Background(), node); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if api.deleteCalls != 1 || api.firewall == nil {
		t.Fatalf("delete calls=%d firewall=%#v", api.deleteCalls, api.firewall)
	}
}

func TestDeleteRejectsServerNotOwnedByBootstrapper(t *testing.T) {
	api := &fakeAPI{server: &hcloudapi.Server{ID: 42, Name: "cloud-1"}}
	backend := hcloudbackend.New(api)

	if err := backend.Delete(context.Background(), hcloudNode()); err == nil {
		t.Fatal("Delete() error = nil, want ownership error")
	}
	if api.deleteCalls != 0 {
		t.Fatalf("delete calls = %d, want 0", api.deleteCalls)
	}
}

func TestCreateRejectsPathOnlyUserData(t *testing.T) {
	api := &fakeAPI{}
	backend := hcloudbackend.New(api)
	_, err := backend.Create(context.Background(), hcloudNode(), "/tmp/user-data.yaml")
	if err == nil {
		t.Fatal("expected path rejection")
	}
	if api.createServerOpt.UserData != "" {
		t.Fatalf("provider received %q", api.createServerOpt.UserData)
	}
}

func TestCreateReceivesFullCloudConfig(t *testing.T) {
	api := &fakeAPI{}
	backend := hcloudbackend.New(api)
	userData := "#cloud-config\nruncmd:\n  - echo join\nJOIN_TOKEN: kept-in-content\n"
	if _, err := backend.Create(context.Background(), hcloudNode(), userData); err != nil {
		t.Fatal(err)
	}
	if api.createServerOpt.UserData != userData {
		t.Fatalf("UserData = %q", api.createServerOpt.UserData)
	}
}

func TestVerifyRejectsStoppedServer(t *testing.T) {
	api := &fakeAPI{server: &hcloudapi.Server{ID: 42, Name: "cloud-1", Status: hcloudapi.ServerStatusOff}}
	backend := hcloudbackend.New(api)

	if err := backend.Verify(context.Background(), hcloudNode()); err == nil {
		t.Fatal("Verify() error = nil, want stopped-server error")
	}
}
