package host

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
)

func testKey(letter string) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(letter, 32)))
}

// remote adds an agent at Oracle with a tunnel to the server.
func remoteLaboratory() Inventory {
	i := laboratory()
	i.Hosts.Defaults.SSH = Settings{User: "root", Port: 22, AuthorizedKeys: []string{"ssh-ed25519 public"}}
	central := i.Hosts.Nodes["central"]
	central.Address, central.WireGuard = "192.0.2.17", &WireGuard{Address: "10.9.0.2", PublicKey: testKey("c"), PrivateKey: reference("CENTRAL")}
	i.Hosts.Nodes["central"] = central
	i.Hosts.Nodes["far-away"] = Node{Role: Agent, Architecture: "arm64", Address: "10.9.0.1", JoinToken: reference("JOIN"),
		OCI: &OCI{PrivateAddress: "10.8.0.5", PublicAddress: "198.51.100.7", SSHPort: 2222}, WireGuard: &WireGuard{PublicKey: testKey("f"), PrivateKey: reference("FAR")}}
	return i
}

func TestAgentAtOracle(t *testing.T) {
	inv, root := remoteLaboratory(), checkout(t)
	const tunnel = connections + "wg-home.nmconnection"
	write(t, root, "infrastructure/hosts/far-away/files"+tunnel, "{{ host.wireguardPrivateKey }} {{ host.address }} {{ wireguard.central.publicKey }} {{ wireguard.central.address }}/32;{{ wireguard.central.nodeAddress }}/32\n")
	write(t, root, "infrastructure/hosts/central/files"+tunnel, "{{ wireguard.far-away.publicKey }} {{ wireguard.far-away.publicAddress }} {{ wireguard.far-away.address }}\n")
	lookup := func(string) (string, bool) { return testKey("x"), true }
	content := func(name string) string {
		files, err := inv.files(root, name, func(key string) (string, bool) {
			if key == "JOIN" {
				return "K10" + strings.Repeat("a", 64) + "::test-value", true
			}
			return lookup(key)
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(files[slices.IndexFunc(files, func(f file) bool { return f.path == tunnel })].data)
	}
	if got := content("far-away"); got != testKey("x")+" 10.9.0.1 "+testKey("c")+" 10.9.0.2/32;192.0.2.17/32\n" {
		t.Fatal(got)
	}
	if got := content("central"); got != testKey("f")+" 198.51.100.7 10.9.0.1\n" {
		t.Fatal(got)
	}
	if got := inv.host("far-away"); got.Address != "10.9.0.1" || got.port != 2222 {
		t.Fatal(got)
	}
	// Only a server with a tunnel leads there.
	inv.Hosts.Nodes["alone"] = Node{Role: Server, Address: "192.0.2.18"}
	if got := inv.jumpHosts(); len(got) != 1 || got[0].Name != "central" || got[0].Address != "192.0.2.17" || got[0].port != 22 {
		t.Fatal(got)
	}
	delete(inv.Hosts.Nodes, "alone")
	if got := inv.registrationLabels("far-away"); got != `["platform.sphr2k.io/location=oci", "platform.sphr2k.io/role=worker", "platform.sphr2k.io/streaming=true"]` {
		t.Fatal(got)
	}
	if imageVariant("arm64", inv.atOracle("far-away")) != "aarch64-Base" || imageVariant("arm64", inv.atOracle("central")) != "aarch64-RaspberryPi" {
		t.Fatal("wrong image")
	}

	// Oracle configures the network, and the tunnel has a secret.
	files, err := inv.combustion(root, "far-away")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasPrefix(f.name, "NetworkManager") {
			t.Fatal(f.name)
		}
	}

	// Before the machine exists, its peers cannot be configured, but its image can be exported.
	inv.Hosts.Nodes["far-away"].OCI.PublicAddress = ""
	if _, err := inv.files(root, "central", lookup); err == nil {
		t.Fatal("rendered a tunnel without an endpoint")
	}
	if _, err := inv.combustion(root, "far-away"); err != nil {
		t.Fatal(err)
	}
}

func TestInventoryOfOracle(t *testing.T) {
	secret := func(key string) string { return "{secretRef: {provider: lab, key: " + key + "}}" }
	digest := "sha256:" + strings.Repeat("a", 64)
	text := `platform:
  os: {distribution: leap, version: "16.1"}
  kubernetes: {distribution: k3s, version: v1.35.1-k3s1, digest: "` + digest + `", serverToken: ` + secret("TOKEN") + `, agentToken: ` + secret("PASSWORD") + `, oidcIssuer: ` + secret("ISSUER") + `, oidcClientID: ` + secret("CLIENT") + `}
  updates: {enabled: true, maintenanceWindow: {timezone: Europe/Berlin, nodes: "03:00"}}
cluster: {name: lab, apiServerHost: 192.168.10.1, context: test, gitops: {repository: "https://example.org/repo", revision: main, credentials: ` + secret("REPO") + `}}
secrets: {providers: {lab: {type: doppler, project: example, config: dev}}}
hosts:
  defaults: {ssh: {user: root, port: 22, authorizedKeys: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]}}
  pi:
    role: server
    architecture: arm64
    address: 192.168.10.1
    network: {mac: "02:00:00:00:00:01", prefix: 24, gateway: 192.168.10.254, dns: 192.168.10.254}
    wireguard: {address: 10.9.0.2, publicKey: "` + testKey("p") + `", privateKey: ` + secret("PI") + `}
  cloud:
    role: agent
    architecture: arm64
    address: 10.9.0.1
    joinToken: ` + secret("JOIN") + `
    oci: {privateAddress: 10.8.0.5, publicAddress: 203.0.114.7, sshPort: 2222}
    wireguard: {publicKey: "` + testKey("o") + `", privateKey: ` + secret("OCI") + `}
`
	if _, err := DecodeInventory([]byte(text)); err != nil {
		t.Fatal(err)
	}
	for old, wrong := range map[string]string{
		"address: 10.9.0.2":          "address: 10.9.0.1",
		"{address: 10.9.0.2, ":       "{",
		"privateAddress: 10.8.0.5":   "privateAddress: 192.168.10.1",
		"publicAddress: 203.0.114.7": "publicAddress: 10.8.0.5",
		testKey("o"):                 testKey("p"),
		"address: 10.9.0.1\n":        "address: 10.9.0.1\n    network: {mac: \"02:00:00:00:00:02\", prefix: 24, gateway: 10.9.0.254, dns: 10.9.0.254}\n",
		"sshPort: 2222":              "sshPort: 2222, sshHostKey: wrong",
		"role: agent":                "role: server",
		"    oci: {privateAddress: 10.8.0.5, publicAddress: 203.0.114.7, sshPort: 2222}\n": "",
	} {
		changed := strings.Replace(text, old, wrong, 1)
		if changed == text {
			t.Fatal("nothing replaced", old)
		}
		if _, err := DecodeInventory([]byte(changed)); err == nil {
			t.Fatal("accepted", wrong)
		}
	}
}
