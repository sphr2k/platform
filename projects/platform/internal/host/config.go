// Package host manages the machines independently of Kubernetes availability: the
// nodes of the cluster and the edge.
package host

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"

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
	LVM                         *VolumeGroup `yaml:"lvm,omitempty"`
	Network                     StaticNetwork
	Address, Architecture, Role string
	// Server makes a worker a server of k3s as well. It keeps its role and runs pods.
	Server bool
	K3s    struct {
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
		Address string          `yaml:"workerAddress"`
		Key     secretref.Value `yaml:"wireguardPrivateKey"`
		Public  string          `yaml:"publicIPv4"`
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

// server is true for every node that runs the API.
func (n Node) server() bool { return n.Role == "server" || n.Server }

var label = regexp.MustCompile("^[a-z][a-z0-9-]{0,61}[a-z0-9]$")

// Directories below infrastructure/hosts that are not hosts.
var reserved = []string{"common", "node", "server", "agent", "control-plane", "worker", EdgeRole}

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
	if d := i.Platform.Datastore; d != nil {
		for _, r := range []secretref.Value{d.S3.AccessKeyID, d.S3.SecretAccessKey, d.Peer.Certificate, d.Peer.PrivateKey} {
			if err := i.Secrets.Providers.Check(r); err != nil {
				return err
			}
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
		if slices.Contains(reserved, id) || !label.MatchString(id) || err != nil || !a.Is4() || !a.IsPrivate() || seen[n.Address] {
			return fmt.Errorf("%w: name or address of %s", bad, id)
		}
		seen[n.Address] = true
		mac := strings.ToLower(n.Network.MAC)
		if seen[mac] || n.Network.validate(a) != nil {
			return fmt.Errorf("%w: static network for %s", bad, id)
		}
		seen[mac] = true
		refs := []secretref.Value{n.K3s.AgentToken}
		switch {
		case n.server():
			if n.K3s.AgentToken == n.K3s.ServerToken {
				return bad
			}
			if n.Role == "server" {
				servers++
				if n.Address != i.Cluster.API {
					return bad
				}
			} else if i.Platform.Datastore == nil {
				return fmt.Errorf("%w: %s needs platform.datastore, because SQLite serves one server only", bad, id)
			}
			refs = []secretref.Value{n.K3s.ServerToken, n.K3s.AgentToken, n.K3s.Issuer, n.K3s.Client}
		case n.Role == "agent":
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
		if err := i.Secrets.Providers.Check(g.Key); err != nil {
			return err
		}
		for _, v := range []string{g.Public, g.Address} {
			a, err := netip.ParseAddr(v)
			if err != nil || !a.Is4() || !a.IsGlobalUnicast() {
				return bad
			}
		}
	}
	if i.hasEdge() {
		if err := i.validateEdge(); err != nil {
			return err
		}
	}
	if servers != 1 {
		return bad
	}
	return nil
}
