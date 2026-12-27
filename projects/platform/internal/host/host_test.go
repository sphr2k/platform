package host

import (
	"os"
	"strings"
	"testing"
)

func TestInventory(t *testing.T) {
	digest := strings.Repeat("a", 64)
	text := `platform:
  os: {distribution: leap, version: "16.1"}
  kubernetes: {distribution: k3s, version: v1.35.1-k3s1, digest: "sha256:` + digest + `"}
  datastore:
    distribution: t4
    version: 1.8.2
    digest: "sha256:` + digest + `"
    s3: {endpoint: "https://s3.example.org", bucket: state, accessKeyID: {secretRef: {provider: lab, key: ID}}, secretAccessKey: {secretRef: {provider: lab, key: SECRET}}}
    peer: {certificate: {secretRef: {provider: lab, key: CERT}}, privateKey: {secretRef: {provider: lab, key: KEY}}}
  updates:
    enabled: true
    maintenanceWindow: {timezone: Europe/Berlin, controlPlane: "03:00", worker: "04:00"}
cluster:
  name: lab
  apiServerHost: 192.168.10.1
  context: test
  gitops: {repository: "https://example.org/repo", revision: main, credentials: {secretRef: {provider: lab, key: REPO}}}
secrets:
  providers:
    lab: {type: doppler, project: example, config: dev}
hosts:
  defaults:
    ssh:
      user: root
      port: 22
      authorizedKeys: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
  pi:
    role: control-plane
    architecture: arm64
    address: 192.168.10.1
    network: {mac: "02:00:00:00:00:01", prefix: 24, gateway: 192.168.10.254, dns: 192.168.10.254}
    k3s:
      agentToken: {secretRef: {provider: lab, key: JOIN}}
      serverToken: {secretRef: {provider: lab, key: TOKEN}}
      oidcIssuer: {secretRef: {provider: lab, key: ISSUER}}
      oidcClientID: {secretRef: {provider: lab, key: CLIENT}}
`
	path := t.TempDir() + "/inventory.yaml"
	load := func(s string) (Inventory, error) {
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	if _, err := load(text); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		strings.Replace(text, "role: control-plane", "role: control-plane\n    model: rpi4", 1),
		// Hosts install exactly this version.
		strings.Replace(text, "v1.35.1-k3s1", "v1.35", 1),
		strings.Replace(text, ", digest:", ", other:", 1),
		strings.Replace(text, "https://s3.example.org", "s3.example.org", 1),
		strings.Replace(text, "enabled: true", "enabled: true\n    enabled: false", 1),
		strings.Replace(text, "version: \"16.1\"", "version: 16.1", 1),
		strings.Replace(text, "      serverToken: {secretRef: {provider: lab, key: TOKEN}}\n", "", 1),
		strings.Replace(text, "  name: lab", "  externalSecrets: {token: {secretRef: {provider: unknown, key: ESO}}}\n  name: lab", 1),
	} {
		if _, err := load(invalid); err == nil {
			t.Fatal("invalid inventory passed schema or provider checks")
		}
	}
	second := text + `  xps:
    role: worker
    server: true
    architecture: amd64
    address: 192.168.10.2
    network: {mac: "02:00:00:00:00:02", prefix: 24, gateway: 192.168.10.254, dns: 192.168.10.254}
    k3s:
      agentToken: {secretRef: {provider: lab, key: JOIN}}
      serverToken: {secretRef: {provider: lab, key: TOKEN}}
      oidcIssuer: {secretRef: {provider: lab, key: ISSUER}}
      oidcClientID: {secretRef: {provider: lab, key: CLIENT}}
`
	if i, err := load(second); err != nil || !i.Hosts.Nodes["xps"].server() || i.host("xps").Role != Worker {
		t.Fatal("a worker can be a server too", err)
	}
	datastore := second[strings.Index(second, "  datastore:"):strings.Index(second, "  updates:")]
	for _, invalid := range []string{
		strings.Replace(second, datastore, "", 1),
		strings.Replace(second, "    server: true\n", "", 1),
		strings.Replace(second, "role: control-plane", "role: control-plane\n    server: true", 1),
		strings.Replace(second, "role: worker\n    server: true", "role: control-plane", 1),
	} {
		if _, err := load(invalid); err == nil {
			t.Fatal("accepted an invalid second server")
		}
	}
	for _, value := range []string{"192.168.11.1", "192.168.10.1", "192.168.10.255", "invalid"} {
		if _, err := load(strings.Replace(text, "192.168.10.254", value, 1)); err == nil {
			t.Fatal(value)
		}
	}
	for _, badMAC := range []string{"01:00:00:00:00:01", "*", "00:00:00:00:00:00"} {
		if _, err := load(strings.Replace(text, "02:00:00:00:00:01", badMAC, 1)); err == nil {
			t.Fatal(badMAC)
		}
	}
	for _, bad := range []string{strings.Replace(text, "provider: lab", "provider: unknown", 1), strings.Replace(text, "serverToken:", "typo:", 1), strings.Replace(text, "address: 192.168.10.1", "address: 192.168.10.2", 1)} {
		if _, err := load(bad); err == nil {
			t.Fatal("accepted invalid inventory")
		}
	}
}
