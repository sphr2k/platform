package config

import (
	"bytes"
	"fmt"
	"github.com/sphr2k/platform/projects/homelabctl/internal/host"
	"io"
	"net/netip"
	"os"

	"github.com/sphr2k/platform/projects/homelabctl/internal/infrastructure"
	"gopkg.in/yaml.v3"
)

// LoadFile loads a platform configuration from a filesystem path.
func LoadFile(path string) (Platform, error) {
	file, err := os.Open(path)
	if err != nil {
		return Platform{}, fmt.Errorf("open platform config: %w", err)
	}
	defer file.Close()
	return Load(file)
}

type Provider string

const (
	ProviderHCloud Provider = "hcloud"
	ProviderESXi   Provider = "esxi"
	ProviderSpot   Provider = "spot"
	ProviderOCI    Provider = "oci"
)

type Lifecycle string

const (
	LifecycleCattle     Lifecycle = "cattle"
	LifecycleDisposable Lifecycle = "disposable"
	LifecyclePet        Lifecycle = "pet"
)

type FabrikConfig struct {
	ClusterID   string `yaml:"clusterID"`
	AddressPool string `yaml:"addressPool"`
}

type ImageGuard struct {
	Enabled      bool   `yaml:"enabled"`
	ClusterID    string `yaml:"clusterID"`
	PolicySeed   string `yaml:"policySeed"`
	PolicySHA256 string `yaml:"policySHA256"`
}

func (config *ImageGuard) UnmarshalYAML(node *yaml.Node) error {
	for i := 0; i+1 < len(node.Content); i += 2 {
		switch node.Content[i].Value {
		case "artifacts", "action", "allowRuntimeRestart", "acceptanceEvidence":
			return fmt.Errorf("retired ImageGuard operator input %s; use target.hostServices and plan/apply host-service", node.Content[i].Value)
		}
	}
	type plain ImageGuard
	return node.Decode((*plain)(config))
}

type TargetConfig struct {
	Infrastructure    *infrastructure.Config `yaml:"infrastructure"`
	HostServices      map[string]HostService `yaml:"hostServices"`
	ImageGuard        *ImageGuard            `yaml:"imageguard"`
	Fabrik            *FabrikConfig          `yaml:"fabrik"`
	OCI               *OCICluster            `yaml:"oci"`
	KubernetesVersion string                 `yaml:"kubernetesVersion"`
	ClusterNetwork    ClusterNetwork         `yaml:"clusterNetwork"`
	ControlPlane      ControlPlane           `yaml:"controlPlane"`
	ExternalDNS       ExternalDNS            `yaml:"externalDNS"`
	Gitops            GitopsTarget           `yaml:"gitops"`
	Ingress           Ingress                `yaml:"ingress"`
	Context           string                 `yaml:"context"`
	ArgocdNamespace   string                 `yaml:"argocdNamespace"`
}

type OCICluster struct {
	Name             string `yaml:"name"`
	VCNCIDR          string `yaml:"vcnCIDR"`
	SubnetCIDR       string `yaml:"subnetCIDR"`
	OmitSearchDomain bool   `yaml:"omitSearchDomain"`
	Worker           *Node  `yaml:"worker"`
}

type ClusterNetwork struct {
	Pods       string `yaml:"pods"`
	Services   string `yaml:"services"`
	Lan        string `yaml:"lan"`
	LanGateway string `yaml:"lanGateway"`
}

type ControlPlane struct {
	APIFQDN          string `yaml:"apiFQDN"`
	APIPort          int    `yaml:"apiPort"`
	KonnectivityFQDN string `yaml:"konnectivityFQDN"`
}

type ExternalDNS struct {
	DomainFilters []string `yaml:"domainFilters"`
	TxtOwnerId    string   `yaml:"txtOwnerId"`
}

type GitopsTarget struct {
	Repository string `yaml:"repository"`
	Revision   string `yaml:"revision"`
}

type Ingress struct {
	PublicIPv4 string `yaml:"publicIPv4"`
}

type Platform struct {
	Nodes   []Node
	Targets map[string]TargetConfig `yaml:"targets"`
}

func (p Platform) TargetConfig(name string) (TargetConfig, bool) {
	cfg, ok := p.Targets[name]
	return cfg, ok
}

type Node struct {
	Name                string              `yaml:"name"`
	State               string              `yaml:"state"`
	CiliumIPv6PodCIDR   string              `yaml:"ciliumIPv6PodCIDR"`
	Provider            Provider            `yaml:"provider"`
	Lifecycle           Lifecycle           `yaml:"lifecycle"`
	Auth                Auth                `yaml:"auth"`
	ProviderCredentials ProviderCredentials `yaml:"providerCredentials"`
	Network             Network             `yaml:"network"`
	Resources           Resources           `yaml:"resources"`
	Storage             Storage             `yaml:"storage"`
	Placement           Placement           `yaml:"placement"`
	Image               Image               `yaml:"image"`
	Debug               Debug               `yaml:"debug"`
	Labels              map[string]string   `yaml:"labels"`
}

type ProviderCredentials struct {
	DopplerSecret string `yaml:"dopplerSecret"`
}

type Auth struct {
	Port         int    `yaml:"port,omitempty"`
	Username     string `yaml:"username"`
	SSHPublicKey string `yaml:"sshPublicKey"`
}

type Network struct {
	Interface string   `yaml:"interface"`
	IPv4      IPv4     `yaml:"ipv4"`
	DNS       []string `yaml:"dns"`
}

type IPv4 struct {
	Address      string `yaml:"address"`
	Gateway      string `yaml:"gateway"`
	PrefixLength int    `yaml:"prefixLength"`
}

type Resources struct {
	CPU       int `yaml:"cpu"`
	MemoryMiB int `yaml:"memoryMiB"`
}

type Storage struct {
	Datastore string `yaml:"datastore"`
	DiskGiB   int    `yaml:"diskGiB"`
}

type Placement struct {
	Location           string        `yaml:"location"`
	ServerType         string        `yaml:"serverType"`
	Datacenter         string        `yaml:"datacenter"`
	ESXiHost           string        `yaml:"esxiHost"`
	Portgroup          string        `yaml:"portgroup"`
	Folder             string        `yaml:"folder"`
	ResourcePool       string        `yaml:"resourcePool"`
	Firewall           string        `yaml:"firewall"`
	InboundRules       []InboundRule `yaml:"inboundRules"`
	Org                string        `yaml:"org"`
	Cloudspace         string        `yaml:"cloudspace"`
	Pool               string        `yaml:"pool"`
	BidPrice           string        `yaml:"bidPrice"`
	PrimaryIPv4        string        `yaml:"primaryIPv4"`
	PrimaryIPv6        string        `yaml:"primaryIPv6"`
	AvailabilityDomain string        `yaml:"availabilityDomain"`
	VCNCIDR            string        `yaml:"vcnCIDR"`
	SubnetCIDR         string        `yaml:"subnetCIDR"`
}

type InboundRule struct {
	Protocol    string   `yaml:"protocol"`
	Port        string   `yaml:"port"`
	SourceCIDRs []string `yaml:"sourceCIDRs"`
	Description string   `yaml:"description"`
}

type Image struct {
	Name string `yaml:"name"`
	URL  string `yaml:"url"`
}

type Debug struct {
	SerialConsole struct {
		Enabled bool `yaml:"enabled"`
	} `yaml:"serialConsole"`
}

type rawPlatform struct {
	Platform, Cluster, Hosts yaml.Node
	Nodes                    map[string][]Node       `yaml:"nodes"`
	Targets                  map[string]TargetConfig `yaml:"targets"`
}

func Load(r io.Reader) (Platform, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return Platform{}, err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(false)
	var raw rawPlatform
	if err := decoder.Decode(&raw); err != nil {
		return Platform{}, fmt.Errorf("decode platform config: %w", err)
	}

	if raw.Platform.Kind != 0 || raw.Cluster.Kind != 0 || raw.Hosts.Kind != 0 {
		inv, err := host.DecodeInventory(data)
		if err != nil {
			return Platform{}, err
		}
		c := inv.Cluster
		raw.Targets = map[string]TargetConfig{inv.Platform.Kubernetes.Distribution: {Context: c.Context, KubernetesVersion: inv.Platform.Kubernetes.Version, Gitops: GitopsTarget{Repository: c.GitOps.Repository, Revision: c.GitOps.Revision}}}
	}
	groups := []string{"cloud", "local"}
	seen := make(map[string]struct{})
	var ciliumIPv6PodCIDRs []netip.Prefix
	var result Platform
	for _, group := range groups {
		for _, node := range raw.Nodes[group] {
			if node.Name == "" {
				return Platform{}, fmt.Errorf("node in %s has no name", group)
			}
			if _, ok := seen[node.Name]; ok {
				return Platform{}, fmt.Errorf("duplicate node name %q", node.Name)
			}
			seen[node.Name] = struct{}{}
			normalizeNode(&node, group)
			if err := validateNode(node); err != nil {
				return Platform{}, err
			}
			if node.CiliumIPv6PodCIDR != "" {
				prefix, _ := netip.ParsePrefix(node.CiliumIPv6PodCIDR)
				for _, assigned := range ciliumIPv6PodCIDRs {
					if prefix.Overlaps(assigned) {
						return Platform{}, fmt.Errorf("node %q has overlapping Cilium IPv6 PodCIDR %q", node.Name, node.CiliumIPv6PodCIDR)
					}
				}
				ciliumIPv6PodCIDRs = append(ciliumIPv6PodCIDRs, prefix)
			}
			result.Nodes = append(result.Nodes, node)
		}
	}
	for name, target := range raw.Targets {
		if err := validateHostServices(target.HostServices); err != nil {
			return Platform{}, fmt.Errorf("target %s: %w", name, err)
		}
	}
	result.Targets = raw.Targets
	return result, nil
}

func normalizeNode(node *Node, group string) {
	if node.Provider == "local" || (node.Provider == "" && group == "local") {
		node.Provider = ProviderESXi
	}
	if node.Provider == "" && group == "cloud" {
		node.Provider = ProviderHCloud
	}
	if node.Lifecycle == "" {
		if group == "local" {
			node.Lifecycle = LifecyclePet
		} else {
			node.Lifecycle = LifecycleCattle
		}
	}
	if node.Auth.Username == "" {
		node.Auth.Username = "ubuntu"
	}
	if node.Provider == ProviderESXi && node.Placement.Datacenter == "" {
		node.Placement.Datacenter = "ha-datacenter"
	}
}

func validateNode(node Node) error {
	if node.State != "" && node.State != "present" && node.State != "absent" {
		return fmt.Errorf("node %q has unsupported state %q", node.Name, node.State)
	}
	if node.CiliumIPv6PodCIDR != "" {
		prefix, err := netip.ParsePrefix(node.CiliumIPv6PodCIDR)
		if err != nil || !prefix.Addr().Is6() || prefix.Bits() != 96 {
			return fmt.Errorf("node %q has invalid ciliumIPv6PodCIDR %q (must be an IPv6 /96)", node.Name, node.CiliumIPv6PodCIDR)
		}
	}
	switch node.Provider {
	case ProviderHCloud, ProviderESXi, ProviderSpot, ProviderOCI:
	default:
		return fmt.Errorf("node %q has unsupported provider %q", node.Name, node.Provider)
	}
	switch node.Lifecycle {
	case LifecycleCattle, LifecycleDisposable, LifecyclePet:
	default:
		return fmt.Errorf("node %q has unsupported lifecycle %q", node.Name, node.Lifecycle)
	}
	if node.Auth.Username == "" || node.Auth.SSHPublicKey == "" {
		return fmt.Errorf("node %q auth username and sshPublicKey are required", node.Name)
	}
	if node.Provider == ProviderSpot {
		if node.Lifecycle == LifecyclePet {
			return fmt.Errorf("node %q cannot use pet lifecycle with Spot", node.Name)
		}
		if node.Placement.Location == "" || node.Placement.ServerType == "" || node.Placement.Org == "" || node.Placement.Cloudspace == "" || node.Placement.Pool == "" || node.Placement.BidPrice == "" || node.Image.Name == "" {
			return fmt.Errorf("node %q Spot org, cloudspace, pool, bidPrice, placement, and image are required", node.Name)
		}
	}
	if node.Provider == ProviderOCI {
		if node.Lifecycle == LifecyclePet {
			return fmt.Errorf("node %q cannot use pet lifecycle with OCI", node.Name)
		}
		if node.Placement.Location != "eu-frankfurt-1" || node.Placement.ServerType != "VM.Standard.A1.Flex" || node.Placement.AvailabilityDomain != "1" || node.Image.Name != "ubuntu-24.04-arm64" || node.Resources.CPU != 2 || node.Resources.MemoryMiB != 12288 || node.Storage.DiskGiB != 200 || node.Placement.VCNCIDR != "10.72.0.0/16" || node.Placement.SubnetCIDR != "10.72.0.0/24" {
			return fmt.Errorf("node %q OCI declaration must match the Always Free A1 envelope", node.Name)
		}
		if node.ProviderCredentials.DopplerSecret == "" {
			return fmt.Errorf("node %q OCI Doppler credentials secret is required", node.Name)
		}
		if _, err := netip.ParsePrefix(node.Placement.VCNCIDR); err != nil {
			return fmt.Errorf("node %q has invalid OCI vcnCIDR", node.Name)
		}
		if _, err := netip.ParsePrefix(node.Placement.SubnetCIDR); err != nil {
			return fmt.Errorf("node %q has invalid OCI subnetCIDR", node.Name)
		}
	}
	if node.Provider == ProviderHCloud {
		if node.Lifecycle == LifecyclePet {
			return fmt.Errorf("node %q cannot use pet lifecycle with HCloud", node.Name)
		}
		if node.Placement.Location == "" || node.Placement.ServerType == "" || node.Placement.Firewall == "" || node.Image.Name == "" {
			return fmt.Errorf("node %q HCloud placement, firewall, and image are required", node.Name)
		}
		if node.Placement.PrimaryIPv4 != "" {
			if _, err := netip.ParseAddr(node.Placement.PrimaryIPv4); err != nil {
				return fmt.Errorf("node %q has invalid primaryIPv4 %q", node.Name, node.Placement.PrimaryIPv4)
			}
		}
		if node.Placement.PrimaryIPv6 != "" {
			address, err := netip.ParseAddr(node.Placement.PrimaryIPv6)
			if err != nil || !address.Is6() {
				return fmt.Errorf("node %q has invalid primaryIPv6 %q", node.Name, node.Placement.PrimaryIPv6)
			}
		}
		for index, rule := range node.Placement.InboundRules {
			if rule.Protocol != "tcp" && rule.Protocol != "udp" {
				return fmt.Errorf("node %q inboundRules[%d] has unsupported protocol %q", node.Name, index, rule.Protocol)
			}
			if rule.Port == "" {
				return fmt.Errorf("node %q inboundRules[%d] port is required", node.Name, index)
			}
			if len(rule.SourceCIDRs) == 0 {
				return fmt.Errorf("node %q inboundRules[%d] sourceCIDRs are required", node.Name, index)
			}
			for _, value := range rule.SourceCIDRs {
				if _, err := netip.ParsePrefix(value); err != nil {
					return fmt.Errorf("node %q inboundRules[%d] has invalid source CIDR %q", node.Name, index, value)
				}
			}
		}
	}
	if node.Provider == ProviderESXi {
		if node.Network.Interface == "" || node.Network.IPv4.Address == "" || node.Network.IPv4.Gateway == "" || node.Network.IPv4.PrefixLength < 1 || node.Network.IPv4.PrefixLength > 32 {
			return fmt.Errorf("node %q complete ESXi IPv4 network is required", node.Name)
		}
		if _, err := netip.ParseAddr(node.Network.IPv4.Address); err != nil {
			return fmt.Errorf("node %q has invalid ESXi IPv4 address %q", node.Name, node.Network.IPv4.Address)
		}
		if _, err := netip.ParseAddr(node.Network.IPv4.Gateway); err != nil {
			return fmt.Errorf("node %q has invalid ESXi IPv4 gateway %q", node.Name, node.Network.IPv4.Gateway)
		}
		if node.Resources.CPU < 1 || node.Resources.MemoryMiB < 1 || node.Storage.Datastore == "" || node.Storage.DiskGiB < 1 || node.Placement.ESXiHost == "" || node.Placement.Portgroup == "" || node.Image.URL == "" {
			return fmt.Errorf("node %q ESXi compute, storage, placement, and image are required", node.Name)
		}
	}
	return nil
}

func (p Platform) Node(name string) (Node, error) {
	for _, node := range p.Nodes {
		if node.Name == name {
			return node, nil
		}
	}
	return Node{}, fmt.Errorf("node %q not found", name)
}
