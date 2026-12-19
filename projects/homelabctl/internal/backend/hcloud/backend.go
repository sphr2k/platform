package hcloud

import (
	"context"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	hcloudapi "github.com/hetznercloud/hcloud-go/v2/hcloud"
	"github.com/hetznercloud/hcloud-go/v2/hcloud/exp/kit/sshutil"
	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

const managedBy = "node-bootstrap"

type API interface {
	GetServer(context.Context, string) (*hcloudapi.Server, *hcloudapi.Response, error)
	CreateServer(context.Context, hcloudapi.ServerCreateOpts) (*hcloudapi.ServerCreateResult, *hcloudapi.Response, error)
	DeleteServer(context.Context, *hcloudapi.Server) error
	GetImage(context.Context, string) (*hcloudapi.Image, error)
	GetServerType(context.Context, string) (*hcloudapi.ServerType, error)
	GetLocation(context.Context, string) (*hcloudapi.Location, error)
	GetSSHKey(context.Context, string) (*hcloudapi.SSHKey, error)
	GetSSHKeyByFingerprint(context.Context, string) (*hcloudapi.SSHKey, error)
	CreateSSHKey(context.Context, string, string) (*hcloudapi.SSHKey, error)
	GetFirewall(context.Context, string) (*hcloudapi.Firewall, error)
	CreateFirewall(context.Context, hcloudapi.FirewallCreateOpts) (*hcloudapi.Firewall, error)
	SetFirewallRules(context.Context, *hcloudapi.Firewall, []hcloudapi.FirewallRule) error
	GetPrimaryIPByIP(context.Context, string) (*hcloudapi.PrimaryIP, error)
	DisablePrimaryIPAutoDelete(context.Context, *hcloudapi.PrimaryIP) error
}

type Backend struct {
	api API
}

func New(api API) *Backend {
	return &Backend{api: api}
}

func NewClient(client *hcloudapi.Client) *Backend {
	return New(&clientAPI{client: client})
}

func (b *Backend) Inspect(ctx context.Context, node config.Node) (backend.State, error) {
	server, _, err := b.api.GetServer(ctx, node.Name)
	if err != nil {
		return backend.State{}, err
	}
	if server == nil {
		return backend.State{Name: node.Name}, nil
	}
	firewallDrift, err := b.firewallDrift(ctx, node)
	if err != nil {
		return backend.State{}, err
	}
	ipv4 := ""
	if server.PublicNet.IPv4.IP != nil {
		ipv4 = server.PublicNet.IPv4.IP.String()
	}
	ipv6 := ""
	if server.PublicNet.IPv6.IP != nil {
		ipv6 = server.PublicNet.IPv6.IP.String()
	}
	serverType, location, image := "", "", ""
	if server.ServerType != nil {
		serverType = server.ServerType.Name
	}
	if server.Location != nil {
		location = server.Location.Name
	}
	if server.Image != nil {
		image = server.Image.Name
	}
	created := ""
	if !server.Created.IsZero() {
		created = server.Created.UTC().Format(time.RFC3339)
	}
	return backend.State{
		Exists:        true,
		Name:          server.Name,
		ID:            strconv.FormatInt(server.ID, 10),
		Status:        string(server.Status),
		IPv4:          ipv4,
		IPv6:          ipv6,
		Type:          serverType,
		Location:      location,
		Image:         image,
		Created:       created,
		Locked:        server.Locked,
		Rescue:        server.RescueEnabled,
		FirewallDrift: firewallDrift,
	}, nil
}

func (b *Backend) Create(ctx context.Context, node config.Node, userData string) (backend.CreateResult, error) {
	if err := rejectPathUserData(userData); err != nil {
		return backend.CreateResult{}, err
	}
	image, err := b.api.GetImage(ctx, node.Image.Name)
	if err != nil {
		return backend.CreateResult{}, fmt.Errorf("get image %q: %w", node.Image.Name, err)
	}
	if image == nil {
		return backend.CreateResult{}, fmt.Errorf("image %q not found", node.Image.Name)
	}
	serverType, err := b.api.GetServerType(ctx, node.Placement.ServerType)
	if err != nil {
		return backend.CreateResult{}, fmt.Errorf("get server type %q: %w", node.Placement.ServerType, err)
	}
	if serverType == nil {
		return backend.CreateResult{}, fmt.Errorf("server type %q not found", node.Placement.ServerType)
	}
	location, err := b.api.GetLocation(ctx, node.Placement.Location)
	if err != nil {
		return backend.CreateResult{}, fmt.Errorf("get location %q: %w", node.Placement.Location, err)
	}
	if location == nil {
		return backend.CreateResult{}, fmt.Errorf("location %q not found", node.Placement.Location)
	}

	sshKey, err := b.ensureSSHKey(ctx, node)
	if err != nil {
		return backend.CreateResult{}, err
	}
	firewall, err := b.ensureFirewall(ctx, node)
	if err != nil {
		return backend.CreateResult{}, err
	}

	labels := copyLabels(node.Labels)
	labels["homelab.sphr2k.io/managed-by"] = managedBy
	labels["homelab.sphr2k.io/lifecycle"] = string(node.Lifecycle)
	labels["homelab.sphr2k.io/location"] = "cloud"
	labelValues := make(map[string]any, len(labels))
	for key, value := range labels {
		labelValues[key] = value
	}
	if _, err := hcloudapi.ValidateResourceLabels(labelValues); err != nil {
		return backend.CreateResult{}, fmt.Errorf("validate server labels: %w", err)
	}
	publicNet := &hcloudapi.ServerCreatePublicNet{
		EnableIPv4: true,
		EnableIPv6: false,
	}
	if node.Placement.PrimaryIPv4 != "" {
		primaryIP, err := b.readyPrimaryIPv4(ctx, node.Placement.PrimaryIPv4)
		if err != nil {
			return backend.CreateResult{}, err
		}
		publicNet.IPv4 = primaryIP
	}
	if node.Placement.PrimaryIPv6 != "" {
		primaryIP, err := b.readyPrimaryIPv6(ctx, node.Placement.PrimaryIPv6)
		if err != nil {
			return backend.CreateResult{}, err
		}
		publicNet.IPv6 = primaryIP
	}
	start := true
	result, _, err := b.api.CreateServer(ctx, hcloudapi.ServerCreateOpts{
		Name:             node.Name,
		ServerType:       serverType,
		Image:            image,
		SSHKeys:          []*hcloudapi.SSHKey{sshKey},
		Location:         location,
		UserData:         userData,
		Labels:           labels,
		Firewalls:        []*hcloudapi.ServerCreateFirewall{{Firewall: *firewall}},
		PublicNet:        publicNet,
		StartAfterCreate: &start,
	})
	if err != nil {
		return backend.CreateResult{}, fmt.Errorf("create server: %w", err)
	}
	server := result.Server
	deadline := time.Now().Add(3 * time.Minute)
	for {
		server, _, err = b.api.GetServer(ctx, node.Name)
		if err != nil {
			return backend.CreateResult{}, fmt.Errorf("get server after create: %w", err)
		}
		if server != nil && server.PublicNet.IPv4.IP != nil && server.Status == hcloudapi.ServerStatusRunning {
			break
		}
		if time.Now().After(deadline) {
			status := ""
			if server != nil {
				status = string(server.Status)
			}
			return backend.CreateResult{}, fmt.Errorf("timeout waiting for server %q to become running (status %s)", node.Name, status)
		}
		select {
		case <-ctx.Done():
			return backend.CreateResult{}, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}

	return backend.CreateResult{
		ProviderID: strconv.FormatInt(server.ID, 10),
		PublicIPv4: server.PublicNet.IPv4.IP.String(),
	}, nil
}

func (b *Backend) Delete(ctx context.Context, node config.Node) error {
	server, _, err := b.api.GetServer(ctx, node.Name)
	if err != nil {
		return err
	}
	if server == nil {
		return fmt.Errorf("server %q not found", node.Name)
	}
	if server.Labels["homelab.sphr2k.io/managed-by"] != managedBy {
		return fmt.Errorf("server %q is not owned by %s", node.Name, managedBy)
	}
	return b.api.DeleteServer(ctx, server)
}

func (b *Backend) Verify(ctx context.Context, node config.Node) error {
	state, err := b.Inspect(ctx, node)
	if err != nil {
		return err
	}
	if !state.Exists {
		return fmt.Errorf("server %q not found", node.Name)
	}
	if state.Status != string(hcloudapi.ServerStatusRunning) {
		return fmt.Errorf("server %q status is %s, want running", node.Name, state.Status)
	}
	if state.IPv4 == "" {
		return fmt.Errorf("server %q has no public IPv4", node.Name)
	}
	if node.Placement.PrimaryIPv4 != "" && state.IPv4 != node.Placement.PrimaryIPv4 {
		return fmt.Errorf("server %q ipv4 is %s, want primaryIPv4 %s", node.Name, state.IPv4, node.Placement.PrimaryIPv4)
	}
	return nil
}

func (b *Backend) ensureSSHKey(ctx context.Context, node config.Node) (*hcloudapi.SSHKey, error) {
	name := node.Name
	key, err := b.api.GetSSHKey(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("get SSH key %q: %w", name, err)
	}
	if key != nil {
		if key.PublicKey != node.Auth.SSHPublicKey {
			return nil, fmt.Errorf("SSH key %q exists with different public key", name)
		}
		return key, nil
	}
	if node.Auth.SSHPublicKey == "" {
		return nil, fmt.Errorf("node %q has no SSH public key", node.Name)
	}
	fingerprint, err := sshutil.GetPublicKeyFingerprint([]byte(node.Auth.SSHPublicKey))
	if err != nil {
		return nil, fmt.Errorf("fingerprint SSH public key for node %q: %w", node.Name, err)
	}
	key, err = b.api.GetSSHKeyByFingerprint(ctx, fingerprint)
	if err != nil {
		return nil, fmt.Errorf("get SSH key by fingerprint %q: %w", fingerprint, err)
	}
	if key != nil {
		return key, nil
	}
	key, err = b.api.CreateSSHKey(ctx, name, node.Auth.SSHPublicKey)
	if err != nil {
		return nil, fmt.Errorf("create SSH key %q: %w", name, err)
	}
	return key, nil
}

func (b *Backend) ensureFirewall(ctx context.Context, node config.Node) (*hcloudapi.Firewall, error) {
	name := node.Placement.Firewall
	if name == "" {
		name = node.Name
	}
	firewall, err := b.api.GetFirewall(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("get firewall %q: %w", name, err)
	}
	rules, err := firewallRules(node.Placement.InboundRules)
	if err != nil {
		return nil, err
	}
	if firewall != nil {
		if !firewallRulesMatch(firewall.Rules, rules) {
			if err := b.api.SetFirewallRules(ctx, firewall, rules); err != nil {
				return nil, fmt.Errorf("set firewall %q rules: %w", name, err)
			}
			firewall.Rules = rules
		}
		return firewall, nil
	}
	firewall, err = b.api.CreateFirewall(ctx, hcloudapi.FirewallCreateOpts{
		Name:  name,
		Rules: rules,
		Labels: map[string]string{
			"homelab.sphr2k.io/managed-by": managedBy,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("create firewall %q: %w", name, err)
	}
	return firewall, nil
}

func (b *Backend) firewallDrift(ctx context.Context, node config.Node) (bool, error) {
	name := node.Placement.Firewall
	if name == "" {
		name = node.Name
	}
	firewall, err := b.api.GetFirewall(ctx, name)
	if err != nil {
		return false, fmt.Errorf("get firewall %q: %w", name, err)
	}
	if firewall == nil {
		return true, nil
	}
	rules, err := firewallRules(node.Placement.InboundRules)
	if err != nil {
		return false, err
	}
	return !firewallRulesMatch(firewall.Rules, rules), nil
}

func firewallRules(declarations []config.InboundRule) ([]hcloudapi.FirewallRule, error) {
	rules := make([]hcloudapi.FirewallRule, 0, len(declarations))
	for index, declaration := range declarations {
		sources, err := parseNetworks(declaration.SourceCIDRs)
		if err != nil {
			return nil, fmt.Errorf("parse inbound rule %d source CIDRs: %w", index, err)
		}
		protocol := hcloudapi.FirewallRuleProtocol(declaration.Protocol)
		rules = append(rules, inboundRule(protocol, declaration.Port, sources, declaration.Description))
	}
	return rules, nil
}

func inboundRule(protocol hcloudapi.FirewallRuleProtocol, port string, sources []net.IPNet, description string) hcloudapi.FirewallRule {
	return hcloudapi.FirewallRule{
		Direction:   hcloudapi.FirewallRuleDirectionIn,
		Protocol:    protocol,
		Port:        &port,
		SourceIPs:   sources,
		Description: &description,
	}
}

func parseNetworks(values []string) ([]net.IPNet, error) {
	result := make([]net.IPNet, 0, len(values))
	for _, value := range values {
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", value, err)
		}
		result = append(result, *network)
	}
	return result, nil
}

func rejectPathUserData(userData string) error {
	trimmed := strings.TrimSpace(userData)
	if trimmed == "" {
		return fmt.Errorf("user-data is empty")
	}
	if !strings.HasPrefix(trimmed, "#cloud-config") {
		if _, err := os.Stat(trimmed); err == nil {
			return fmt.Errorf("user-data must be cloud-config content, not a filesystem path")
		}
		if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "./") || strings.HasPrefix(trimmed, "../") {
			return fmt.Errorf("user-data must be cloud-config content, not a filesystem path")
		}
	}
	return nil
}

func copyLabels(values map[string]string) map[string]string {
	result := make(map[string]string, len(values)+3)
	for key, value := range values {
		result[key] = value
	}
	return result
}

type clientAPI struct {
	client *hcloudapi.Client
}

func (a *clientAPI) GetServer(ctx context.Context, name string) (*hcloudapi.Server, *hcloudapi.Response, error) {
	return a.client.Server.GetByName(ctx, name)
}

func (a *clientAPI) CreateServer(ctx context.Context, opts hcloudapi.ServerCreateOpts) (*hcloudapi.ServerCreateResult, *hcloudapi.Response, error) {
	result, resp, err := a.client.Server.Create(ctx, opts)
	return &result, resp, err
}

func (a *clientAPI) DeleteServer(ctx context.Context, server *hcloudapi.Server) error {
	_, _, err := a.client.Server.DeleteWithResult(ctx, server)
	return err
}

func (a *clientAPI) GetImage(ctx context.Context, name string) (*hcloudapi.Image, error) {
	value, _, err := a.client.Image.GetByName(ctx, name)
	return value, err
}

func (a *clientAPI) GetServerType(ctx context.Context, name string) (*hcloudapi.ServerType, error) {
	value, _, err := a.client.ServerType.GetByName(ctx, name)
	return value, err
}

func (a *clientAPI) GetLocation(ctx context.Context, name string) (*hcloudapi.Location, error) {
	value, _, err := a.client.Location.GetByName(ctx, name)
	return value, err
}

func (a *clientAPI) GetSSHKey(ctx context.Context, name string) (*hcloudapi.SSHKey, error) {
	value, _, err := a.client.SSHKey.GetByName(ctx, name)
	return value, err
}

func (a *clientAPI) GetSSHKeyByFingerprint(ctx context.Context, fingerprint string) (*hcloudapi.SSHKey, error) {
	value, _, err := a.client.SSHKey.GetByFingerprint(ctx, fingerprint)
	return value, err
}

func (a *clientAPI) CreateSSHKey(ctx context.Context, name, publicKey string) (*hcloudapi.SSHKey, error) {
	value, _, err := a.client.SSHKey.Create(ctx, hcloudapi.SSHKeyCreateOpts{Name: name, PublicKey: publicKey})
	return value, err
}

func (a *clientAPI) GetFirewall(ctx context.Context, name string) (*hcloudapi.Firewall, error) {
	value, _, err := a.client.Firewall.GetByName(ctx, name)
	return value, err
}

func (a *clientAPI) CreateFirewall(ctx context.Context, opts hcloudapi.FirewallCreateOpts) (*hcloudapi.Firewall, error) {
	result, _, err := a.client.Firewall.Create(ctx, opts)
	return result.Firewall, err
}

func (a *clientAPI) SetFirewallRules(ctx context.Context, firewall *hcloudapi.Firewall, rules []hcloudapi.FirewallRule) error {
	_, _, err := a.client.Firewall.SetRules(ctx, firewall, hcloudapi.FirewallSetRulesOpts{Rules: rules})
	return err
}

func (a *clientAPI) GetPrimaryIPByIP(ctx context.Context, ip string) (*hcloudapi.PrimaryIP, error) {
	value, _, err := a.client.PrimaryIP.GetByIP(ctx, ip)
	return value, err
}

func (a *clientAPI) DisablePrimaryIPAutoDelete(ctx context.Context, ip *hcloudapi.PrimaryIP) error {
	off := false
	_, _, err := a.client.PrimaryIP.Update(ctx, ip, hcloudapi.PrimaryIPUpdateOpts{AutoDelete: &off})
	return err
}

func (b *Backend) Update(ctx context.Context, node config.Node) error {
	_, err := b.ensureFirewall(ctx, node)
	return err
}

func firewallRulesMatch(got, want []hcloudapi.FirewallRule) bool {
	if len(got) != len(want) {
		return false
	}
	gotKeys := firewallRuleKeys(got)
	wantKeys := firewallRuleKeys(want)
	for index := range gotKeys {
		if gotKeys[index] != wantKeys[index] {
			return false
		}
	}
	return true
}

func firewallRuleKeys(rules []hcloudapi.FirewallRule) []string {
	keys := make([]string, 0, len(rules))
	for _, rule := range rules {
		sources := make([]string, 0, len(rule.SourceIPs))
		for _, source := range rule.SourceIPs {
			sources = append(sources, source.String())
		}
		sort.Strings(sources)
		port, description := "", ""
		if rule.Port != nil {
			port = *rule.Port
		}
		if rule.Description != nil {
			description = *rule.Description
		}
		keys = append(keys, strings.Join([]string{string(rule.Direction), string(rule.Protocol), port, description, strings.Join(sources, ",")}, "\x00"))
	}
	sort.Strings(keys)
	return keys
}

func (b *Backend) readyPrimaryIPv4(ctx context.Context, address string) (*hcloudapi.PrimaryIP, error) {
	for {
		ip, err := b.api.GetPrimaryIPByIP(ctx, address)
		if err != nil {
			return nil, fmt.Errorf("get primary IPv4 %s: %w", address, err)
		}
		if ip == nil {
			return nil, fmt.Errorf("primary IPv4 %s not found", address)
		}
		if ip.AutoDelete {
			if err := b.api.DisablePrimaryIPAutoDelete(ctx, ip); err != nil {
				return nil, fmt.Errorf("disable auto-delete on primary IPv4 %s: %w", address, err)
			}
			ip.AutoDelete = false
		}
		if ip.AssigneeID == 0 {
			return ip, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("timeout waiting for primary IPv4 %s to detach: %w", address, ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
}

func (b *Backend) readyPrimaryIPv6(ctx context.Context, address string) (*hcloudapi.PrimaryIP, error) {
	for {
		ip, err := b.api.GetPrimaryIPByIP(ctx, address)
		if err != nil {
			return nil, fmt.Errorf("get primary IPv6 %s: %w", address, err)
		}
		if ip == nil {
			return nil, fmt.Errorf("primary IPv6 %s not found", address)
		}
		if ip.Type != hcloudapi.PrimaryIPTypeIPv6 {
			return nil, fmt.Errorf("primary IP %s has type %s, want IPv6", address, ip.Type)
		}
		if ip.AutoDelete {
			if err := b.api.DisablePrimaryIPAutoDelete(ctx, ip); err != nil {
				return nil, fmt.Errorf("disable auto-delete on primary IPv6 %s: %w", address, err)
			}
			ip.AutoDelete = false
		}
		if ip.AssigneeID == 0 {
			return ip, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("timeout waiting for primary IPv6 %s to detach: %w", address, ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
}
