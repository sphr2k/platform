// Package host manages Kairos nodes independently of Kubernetes availability.
package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/hostupdate"
	"github.com/sphr2k/platform/projects/platform/internal/inventory"
	"github.com/sphr2k/platform/projects/platform/internal/secretref"
	"go.yaml.in/yaml/v4"
	"golang.org/x/crypto/ssh"
)

type Settings struct {
	User           string
	Port           int
	AuthorizedKeys []string `yaml:"authorizedKeys"`
}
type StaticNetwork struct {
	MAC          string `yaml:"mac"`
	Prefix       int
	Gateway, DNS string
}

var ethernetMAC = regexp.MustCompile(`^[0-9a-fA-F][02468aAcCeE](:[0-9a-fA-F]{2}){5}$`)

func (s StaticNetwork) validate(a netip.Addr) error {
	gateway, err := netip.ParseAddr(s.Gateway)
	dns, dnsErr := netip.ParseAddr(s.DNS)
	if !ethernetMAC.MatchString(s.MAC) || s.MAC == "00:00:00:00:00:00" || s.Prefix < 1 || s.Prefix > 30 ||
		err != nil || !gateway.Is4() || gateway == a || dnsErr != nil || !dns.Is4() || !dns.IsGlobalUnicast() {
		return bad
	}
	subnet := netip.PrefixFrom(a, s.Prefix).Masked()
	if !subnet.Contains(gateway) {
		return bad
	}
	for _, addr := range []netip.Addr{a, gateway} {
		if addr == subnet.Addr() || !subnet.Contains(addr.Next()) {
			return bad
		}
	}
	return nil
}

type Node struct {
	LVM                                       *VolumeGroup   `yaml:"lvm,omitempty"`
	PersistentGiB                             int            `yaml:"persistentGiB,omitempty"`
	Network                                   *StaticNetwork `yaml:"network,omitempty"`
	Address, Model, Architecture, Role, Image string
	K3s                                       struct {
		ServerToken secretref.Value `yaml:"serverToken,omitempty"`
		AgentToken  secretref.Value `yaml:"agentToken,omitempty"`
		Issuer      secretref.Value `yaml:"oidcIssuer,omitempty"`
		Client      secretref.Value `yaml:"oidcClientID,omitempty"`
	}
}
type Inventory struct {
	inventory.Spec `yaml:",inline"`
	Secrets        struct{ Providers secretref.Providers }
	Hosts          struct {
		Defaults struct{ SSH Settings }
		Nodes    map[string]Node `yaml:",inline"`
	}
	Gateway struct {
		Worker  string
		Address string `yaml:"workerAddress"`
		Public  string `yaml:"publicIPv4"`
	}
	Edge *Edge
	Auth struct {
		KubernetesAPI struct {
			Issuer   string
			ClientID string `yaml:"clientID"`
		} `yaml:"kubernetesAPI"`
	}
	ExternalDNS map[string]any `yaml:"externalDNS"`
	Other       map[string]any `yaml:",inline"`
}

var label = regexp.MustCompile("^[a-z][a-z0-9-]{0,61}[a-z0-9]$")
var image = regexp.MustCompile("^ghcr[.]io/[a-z0-9_./-]+@sha256:[a-f0-9]{64}$")
var bad = errors.New("invalid host inventory")

func Load(file string) (Inventory, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return Inventory{}, err
	}
	return DecodeInventory(data)
}

// DecodeInventory shares schema and host semantics with the GitOps reader.
func DecodeInventory(data []byte) (Inventory, error) {
	var inv Inventory
	if err := inventory.ValidateDocument(data); err != nil {
		return inv, err
	}
	if yaml.Unmarshal(data, &inv) != nil {
		return inv, bad
	}
	if err := inv.Spec.Validate(); err != nil {
		return inv, err
	}
	if len(inv.Other) != 0 {
		return inv, bad
	}
	for id, n := range inv.Hosts.Nodes {
		switch n.Role {
		case "control-plane":
			n.Role = "server"
		case "worker":
			n.Role = "agent"
		default:
			return inv, bad
		}
		inv.Hosts.Nodes[id] = n
	}
	return inv, inv.validate()
}
func (i Inventory) validate() error {
	if err := i.Secrets.Providers.Check(i.Cluster.GitOps.Credentials); err != nil {
		return err
	}
	if eso := i.Cluster.ExternalSecrets; eso != nil {
		if err := i.Secrets.Providers.Check(eso.Token); err != nil {
			return err
		}
		if eso.Token == i.Cluster.GitOps.Credentials {
			return bad
		}
	}
	s := i.Hosts.Defaults.SSH
	if !label.MatchString(s.User) || s.Port < 1 || s.Port > 65535 || len(s.AuthorizedKeys) == 0 {
		return bad
	}
	for _, k := range s.AuthorizedKeys {
		_, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(k))
		if err != nil || len(opts) != 0 || len(rest) != 0 || strings.ContainsAny(k, "\r\n") {
			return bad
		}
	}
	seen := map[string]bool{}
	servers := 0
	for id, n := range i.Hosts.Nodes {
		a, err := netip.ParseAddr(n.Address)
		if id == "common" || !label.MatchString(id) || err != nil || !a.Is4() || !a.IsPrivate() || seen[n.Address] || !image.MatchString(n.Image) {
			return fmt.Errorf("%w: address or image", bad)
		}
		seen[n.Address] = true
		if n.Network != nil {
			mac := strings.ToLower(n.Network.MAC)
			if seen[mac] || n.Network.validate(a) != nil {
				return fmt.Errorf("%w: static network for %s", bad, id)
			}
			seen[mac] = true
		}
		if !(n.Model == "rpi4" && n.Architecture == "arm64" || n.Model == "generic" && n.Architecture == "amd64") {
			return bad
		}
		refs := []secretref.Value{n.K3s.AgentToken}
		switch n.Role {
		case "server":
			servers++
			if n.Address != i.Cluster.API || n.K3s.AgentToken == n.K3s.ServerToken {
				return bad
			}
			refs = []secretref.Value{n.K3s.ServerToken, n.K3s.AgentToken, n.K3s.Issuer, n.K3s.Client}
		case "agent":
			if n.K3s.ServerToken != (secretref.Value{}) || n.K3s.Issuer != (secretref.Value{}) || n.K3s.Client != (secretref.Value{}) {
				return bad
			}
		default:
			return bad
		}
		for _, r := range refs {
			if err := i.Secrets.Providers.Check(r); err != nil {
				return err
			}
		}
	}
	if g := i.Gateway; g.Worker != "" {
		if i.Hosts.Nodes[g.Worker].Role != "agent" {
			return bad
		}
		for _, v := range []string{g.Public, g.Address} {
			a, err := netip.ParseAddr(v)
			if err != nil || !a.Is4() || !a.IsGlobalUnicast() {
				return bad
			}
		}
	}
	if i.Edge != nil && i.Edge.Name != "" {
		if err := i.validateEdge(); err != nil {
			return err
		}
	}
	if servers != 1 {
		return bad
	}
	return nil
}
func (i Inventory) seed(id string) ([]byte, error) {
	s := i.Hosts.Defaults.SSH
	n := i.Hosts.Nodes[id]
	files := []any{map[string]any{"path": "/etc/platform-host", "permissions": 384, "content": id}, map[string]any{"path": "/etc/ssh/sshd_config.d/00-platform.conf", "permissions": 420, "content": fmt.Sprintf("Port %d\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n", s.Port)}}
	topology, err := i.updateConfig(id)
	if err != nil {
		return nil, err
	}
	files = append(files, map[string]any{"path": "/etc/platform-update.json", "permissions": 384, "content": string(topology)})
	stage := map[string]any{"name": "Host access", "files": files, "users": map[string]any{s.User: map[string]any{"groups": []string{"admin"}, "ssh_authorized_keys": s.AuthorizedKeys}}}
	stages := map[string]any{"boot": []any{stage}}
	if lan := n.Network; lan != nil {
		content := fmt.Sprintf("[Match]\nMACAddress=%s\n\n[Network]\nDHCP=no\nAddress=%s/%d\nGateway=%s\nDNS=%s\nIPv6AcceptRA=yes\n", lan.MAC, n.Address, lan.Prefix, lan.Gateway, lan.DNS)
		network := []any{map[string]any{"name": "Static wired LAN", "files": []any{map[string]any{"path": "/etc/systemd/network/01-" + id + ".network", "permissions": 420, "content": content}}}}
		stages["rootfs.before"] = network
		stages["initramfs"] = network
	}
	doc := map[string]any{"hostname": id, "stages": stages}
	if n.Model == "generic" {
		doc["install"] = map[string]any{"auto": false}
	}
	// Marshal keeps long lines whole. The encoder wraps them, which would show as a change on every host.
	content, err := yaml.Marshal(doc)
	return append([]byte("#cloud-config\n"), content...), err
}

func (i Inventory) updateConfig(id string) ([]byte, error) {
	n, ok := i.Hosts.Nodes[id]
	if !ok {
		return nil, bad
	}
	minor := i.Platform.Kubernetes.Version
	if !hostupdate.ValidMinor(minor) {
		return nil, bad
	}
	t := hostupdate.Topology{Updates: i.Platform.Updates, KairosMinor: i.Platform.OS.Version, Minor: minor, Name: id, Role: n.Role, Model: n.Model, Workers: map[string]string{}}
	for name, other := range i.Hosts.Nodes {
		switch other.Role {
		case "server":
			if t.Server != "" {
				return nil, bad
			}
			t.Server, t.ServerModel = name, other.Model
		case "agent":
			if n.Role == "server" {
				t.Workers[name] = other.Model
			}
		default:
			return nil, bad
		}
	}
	if t.Server == "" {
		return nil, bad
	}
	t.SetupWithoutRestore = n.Role == "server" && i.Platform.Updates.SetupWithoutRestore
	return json.Marshal(t)
}
