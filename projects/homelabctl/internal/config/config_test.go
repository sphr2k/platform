package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

func TestLoadFileReadsPlatformConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "platform.yaml")
	if err := os.WriteFile(path, []byte("targets:\n  clastix:\n    kubernetesVersion: 1.34.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	platform, err := config.LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile() error = %v", err)
	}
	if _, ok := platform.TargetConfig("clastix"); !ok {
		t.Fatal("LoadFile() did not load clastix")
	}
}

func TestLoadFlattensCloudAndLocalNodes(t *testing.T) {
	input := `
nodes:
  cloud:
    - name: cloud-1
      provider: hcloud
      lifecycle: cattle
      auth:
        sshPublicKey: ssh-ed25519 AAAAfake
      providerCredentials:
        dopplerSecret: HCLOUD_TEST_TOKEN
      placement:
        location: nbg1
        serverType: cx33
        firewall: cloud-1
        primaryIPv6: 2a01:4f8:c015:a61e::1
      ciliumIPv6PodCIDR: fd42:244:2::/96
      image:
        name: ubuntu-24.04
  local:
    - name: edge-test
      provider: esxi
      lifecycle: disposable
      auth:
        sshPublicKey: ssh-ed25519 AAAAfake
      providerCredentials:
        dopplerSecret: ESXI_TEST_CREDENTIALS
      network:
        interface: ens192
        ipv4:
          address: 10.0.7.21
          gateway: 10.0.7.1
          prefixLength: 24
        dns: [10.0.7.1]
      resources:
        cpu: 2
        memoryMiB: 2048
      storage:
        datastore: datastore1
        diskGiB: 40
      placement:
        esxiHost: 10.0.7.200
        portgroup: VM Network
      image:
        url: https://example.invalid/ubuntu.ova
`

	platform, err := config.Load(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if len(platform.Nodes) != 2 {
		t.Fatalf("len(Nodes) = %d, want 2", len(platform.Nodes))
	}
	if platform.Nodes[0].Provider != config.ProviderHCloud || platform.Nodes[0].Lifecycle != config.LifecycleCattle {
		t.Fatalf("cloud node = %#v", platform.Nodes[0])
	}
	if got := platform.Nodes[0].Placement.PrimaryIPv6; got != "2a01:4f8:c015:a61e::1" {
		t.Fatalf("cloud node primaryIPv6 = %q", got)
	}
	if got := platform.Nodes[0].CiliumIPv6PodCIDR; got != "fd42:244:2::/96" {
		t.Fatalf("cloud node Cilium IPv6 PodCIDR = %q", got)
	}
	if platform.Nodes[0].ProviderCredentials.DopplerSecret != "HCLOUD_TEST_TOKEN" || platform.Nodes[1].ProviderCredentials.DopplerSecret != "ESXI_TEST_CREDENTIALS" {
		t.Fatalf("provider credential refs = %q, %q", platform.Nodes[0].ProviderCredentials.DopplerSecret, platform.Nodes[1].ProviderCredentials.DopplerSecret)
	}
	if platform.Nodes[1].Provider != config.ProviderESXi || platform.Nodes[1].Lifecycle != config.LifecycleDisposable {
		t.Fatalf("local node = %#v", platform.Nodes[1])
	}
	if got := platform.Nodes[1].Placement.Datacenter; got != "ha-datacenter" {
		t.Fatalf("ESXi datacenter = %q, want ha-datacenter", got)
	}
}

func TestLoadRejectsIPv4AsPrimaryIPv6(t *testing.T) {
	input := `
nodes:
  cloud:
    - name: cloud-1
      provider: hcloud
      lifecycle: cattle
      auth: {sshPublicKey: "ssh-ed25519 AAAAfake"}
      providerCredentials: {dopplerSecret: HCLOUD_TEST_TOKEN}
      placement:
        location: nbg1
        serverType: cx33
        firewall: cloud-1
        primaryIPv6: 192.0.2.1
      image: {name: ubuntu-24.04}
`
	if _, err := config.Load(strings.NewReader(input)); err == nil || !strings.Contains(err.Error(), "invalid primaryIPv6") {
		t.Fatalf("Load() error = %v, want invalid primaryIPv6", err)
	}
}

func TestLoadRejectsNonSlash96CiliumIPv6PodCIDR(t *testing.T) {
	input := `
nodes:
  cloud:
    - name: cloud-1
      provider: hcloud
      lifecycle: cattle
      auth: {sshPublicKey: "ssh-ed25519 AAAAfake"}
      placement: {location: fsn1, serverType: cx23, firewall: fw}
      image: {name: ubuntu-24.04}
      ciliumIPv6PodCIDR: fd42:244:2::/120
`
	if _, err := config.Load(strings.NewReader(input)); err == nil || !strings.Contains(err.Error(), "must be an IPv6 /96") {
		t.Fatalf("Load() error = %v, want invalid Cilium IPv6 /96", err)
	}
}

func TestLoadRejectsOverlappingCiliumIPv6PodCIDRs(t *testing.T) {
	input := `
nodes:
  cloud:
    - name: cloud-1
      provider: hcloud
      lifecycle: cattle
      auth: {sshPublicKey: "ssh-ed25519 AAAAfake"}
      placement: {location: fsn1, serverType: cx23, firewall: fw}
      image: {name: ubuntu-24.04}
      ciliumIPv6PodCIDR: fd42:244:2::/96
    - name: cloud-2
      provider: hcloud
      lifecycle: cattle
      auth: {sshPublicKey: "ssh-ed25519 AAAAfake"}
      placement: {location: fsn1, serverType: cx23, firewall: fw}
      image: {name: ubuntu-24.04}
      ciliumIPv6PodCIDR: fd42:244:2::/96
`
	if _, err := config.Load(strings.NewReader(input)); err == nil || !strings.Contains(err.Error(), "overlapping Cilium IPv6 PodCIDR") {
		t.Fatalf("Load() error = %v, want overlapping Cilium IPv6 PodCIDR", err)
	}
}

func TestLoadAcceptsOnlyDeclaredAlwaysFreeOCINodeEnvelope(t *testing.T) {
	input := `
nodes:
  cloud:
    - name: homelab-node-3
      provider: oci
      lifecycle: cattle
      auth: {username: ubuntu, sshPublicKey: "ssh-ed25519 AAAAfake"}
      providerCredentials: {dopplerSecret: OCI_CREDENTIALS}
      resources: {cpu: 2, memoryMiB: 12288}
      storage: {diskGiB: 200}
      placement:
        location: eu-frankfurt-1
        serverType: VM.Standard.A1.Flex
        availabilityDomain: "1"
        vcnCIDR: 10.72.0.0/16
        subnetCIDR: 10.72.0.0/24
      image: {name: ubuntu-24.04-arm64}
`
	platform, err := config.Load(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got := platform.Nodes[0]; got.Provider != config.ProviderOCI || got.Placement.AvailabilityDomain != "1" || got.Resources.CPU != 2 || got.Resources.MemoryMiB != 12288 || got.Storage.DiskGiB != 200 {
		t.Fatalf("OCI node = %#v", got)
	}
}

func TestLoadRejectsOCIOutsideAlwaysFreeEnvelope(t *testing.T) {
	input := `
nodes:
  cloud:
    - name: homelab-node-3
      provider: oci
      lifecycle: cattle
      auth: {username: ubuntu, sshPublicKey: "ssh-ed25519 AAAAfake"}
      resources: {cpu: 4, memoryMiB: 24576}
      storage: {diskGiB: 200}
      placement: {location: eu-frankfurt-1, serverType: VM.Standard.A1.Flex, availabilityDomain: "1", vcnCIDR: 10.72.0.0/16, subnetCIDR: 10.72.0.0/24}
      image: {name: ubuntu-24.04-arm64}
`
	_, err := config.Load(strings.NewReader(input))
	if err == nil || !strings.Contains(err.Error(), "Always Free") {
		t.Fatalf("Load() error = %v, want Always Free envelope rejection", err)
	}
}

func TestLoadReadsTargetGitOpsRepository(t *testing.T) {
	input := `
targets:
  clastix:
    kubernetesVersion: 1.34.3
    gitops:
      repository: https://github.com/sphr2k/homelab-gitops.git
      revision: main
`

	platform, err := config.Load(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	target, ok := platform.TargetConfig("clastix")
	if !ok {
		t.Fatal("clastix target was not loaded")
	}
	if got, want := target.Gitops.Repository, "https://github.com/sphr2k/homelab-gitops.git"; got != want {
		t.Fatalf("Gitops.Repository = %q, want %q", got, want)
	}
}

func TestLoadInfersExistingLocalNodeAsPetESXi(t *testing.T) {
	input := `
nodes:
  local:
    - name: homelab-node-1
      provider: local
      auth:
        sshPublicKey: ssh-ed25519 AAAAfake
      network:
        interface: ens192
        ipv4:
          address: 10.0.7.20
          gateway: 10.0.7.1
          prefixLength: 24
        dns: [10.0.7.1]
      resources:
        cpu: 4
        memoryMiB: 8192
      storage:
        datastore: datastore1
        diskGiB: 80
      placement:
        esxiHost: 10.0.7.200
        portgroup: VM Network
      image:
        url: https://example.invalid/ubuntu.ova
`

	platform, err := config.Load(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	node := platform.Nodes[0]
	if node.Provider != config.ProviderESXi {
		t.Fatalf("Provider = %q, want %q", node.Provider, config.ProviderESXi)
	}
	if node.Lifecycle != config.LifecyclePet {
		t.Fatalf("Lifecycle = %q, want %q", node.Lifecycle, config.LifecyclePet)
	}
}

func TestLoadRejectsDuplicateNodeNames(t *testing.T) {
	input := `
nodes:
  cloud:
    - name: duplicate
      provider: hcloud
      lifecycle: cattle
      auth: {sshPublicKey: ssh-ed25519 AAAAfake}
      placement: {location: fsn1, serverType: cx33, firewall: duplicate}
      image: {name: ubuntu-24.04}
  local:
    - name: duplicate
      provider: esxi
`

	_, err := config.Load(strings.NewReader(input))
	if err == nil || !strings.Contains(err.Error(), "duplicate node name") {
		t.Fatalf("Load() error = %v, want duplicate node name", err)
	}
}

func TestNodeDesiredState(t *testing.T) {
	for _, state := range []string{"", "present", "absent", "typo"} {
		input := `nodes:
  cloud:
    - name: test
      provider: hcloud
      lifecycle: cattle
      state: "` + state + `"
      auth:
        sshPublicKey: ssh-ed25519 AAAAfake
      placement:
        location: fsn1
        serverType: cx23
        firewall: test
      image:
        name: ubuntu-24.04
`
		platform, err := config.Load(strings.NewReader(input))
		if state == "typo" {
			if err == nil {
				t.Fatal("accepted invalid state")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if platform.Nodes[0].State != state {
			t.Fatalf("state lost: %+v", platform.Nodes[0])
		}
	}
}
