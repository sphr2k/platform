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
	Taints                      []string
	JoinToken                   secretref.Value `yaml:"joinToken,omitempty"`
	OCI                         *OCI            `yaml:"oci,omitempty"`
	WireGuard                   *WireGuard      `yaml:"wireguard,omitempty"`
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
	Edge   *Edge
	Router *inventory.Router
	Auth   struct {
		KubernetesAPI struct {
			Issuer   string
			ClientID string `yaml:"clientID"`
		} `yaml:"kubernetesAPI"`
	}
	ExternalDNS map[string]any `yaml:"externalDNS"`
	Other       map[string]any `yaml:",inline"`
}

var label = regexp.MustCompile("^[a-z][a-z0-9-]{0,61}[a-z0-9]$")

// Directories below infrastructure/hosts that are not hosts.
var reserved = []string{"common", "node", Server, Agent, EdgeRole}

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
	k := i.Platform.Kubernetes
	if k.AgentToken == k.ServerToken {
		return bad
	}
	refs := []secretref.Value{k.ServerToken, k.AgentToken, k.Issuer, k.Client}
	if d := i.Platform.Datastore; d != nil {
		refs = append(refs, d.S3.AccessKeyID, d.S3.SecretAccessKey, d.Peer.Certificate, d.Peer.PrivateKey)
	}
	if d := i.Platform.DockerHub; d != nil {
		refs = append(refs, d.Username, d.Token)
	}
	for _, r := range refs {
		if err := i.Secrets.Providers.Check(r); err != nil {
			return err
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
	claim := func(value string) bool {
		if seen[value] {
			return false
		}
		seen[value] = true
		return true
	}
	servers, reachable := 0, false
	for id, n := range i.Hosts.Nodes {
		a, err := netip.ParseAddr(n.Address)
		if slices.Contains(reserved, id) || !label.MatchString(id) || err != nil || !a.Is4() || !a.IsPrivate() || !claim(n.Address) {
			return fmt.Errorf("%w: name or address of %s", bad, id)
		}
		// Oracle configures the network of its machines.
		if n.OCI == nil && (n.Network.validate(a) != nil || !claim(strings.ToLower(n.Network.MAC))) {
			return fmt.Errorf("%w: static network for %s", bad, id)
		}
		if err := i.validateRemote(id, claim); err != nil {
			return err
		}
		if n.Role == Server {
			servers++
			reachable = reachable || n.Address == i.Cluster.API
		} else if err := i.Secrets.Providers.Check(n.JoinToken); err != nil {
			return err
		}
	}
	if g := i.Gateway; g.Worker != "" {
		// The gateway runs as a pod.
		if n, ok := i.Hosts.Nodes[g.Worker]; !ok || len(n.Taints) > 0 {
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
	if i.Router != nil {
		if err := i.Router.Validate(i.Secrets.Providers); err != nil {
			return err
		}
	}
	// Several servers may share an address that moves between them. No other node has it.
	if shared := servers > 1 && !seen[i.Cluster.API]; !reachable && !shared {
		return fmt.Errorf("%w: no server has the address %s", bad, i.Cluster.API)
	}
	if servers > 1 && i.Platform.Datastore == nil {
		return fmt.Errorf("%w: more than one server needs platform.datastore, because SQLite serves only one", bad)
	}
	return nil
}
