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
  kubernetes: {distribution: k3s, version: v1.35.1-k3s1, digest: "sha256:` + digest + `", serverToken: {secretRef: {provider: lab, key: TOKEN}}, agentToken: {secretRef: {provider: lab, key: PASSWORD}}, oidcIssuer: {secretRef: {provider: lab, key: ISSUER}}, oidcClientID: {secretRef: {provider: lab, key: CLIENT}}}
  datastore:
    distribution: t4
    version: 1.8.2
    digest: "sha256:` + digest + `"
    s3: {endpoint: "https://s3.example.org", bucket: state, accessKeyID: {secretRef: {provider: lab, key: ID}}, secretAccessKey: {secretRef: {provider: lab, key: SECRET}}}
    peer: {certificate: {secretRef: {provider: lab, key: CERT}}, privateKey: {secretRef: {provider: lab, key: KEY}}}
  updates:
    enabled: true
    maintenanceWindow: {timezone: Europe/Berlin, nodes: "03:00"}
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
    role: server
    taints: ["node-role.kubernetes.io/control-plane:NoSchedule"]
    architecture: arm64
    address: 192.168.10.1
    network: {mac: "02:00:00:00:00:01", prefix: 24, gateway: 192.168.10.254, dns: 192.168.10.254}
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
		strings.Replace(text, "role: server", "role: server\n    model: rpi4", 1),
		// Hosts install exactly this version.
		strings.Replace(text, "v1.35.1-k3s1", "v1.35", 1),
		strings.Replace(text, ", digest:", ", other:", 1),
		strings.Replace(text, "https://s3.example.org", "s3.example.org", 1),
		strings.Replace(text, "enabled: true", "enabled: true\n    enabled: false", 1),
		strings.Replace(text, "version: \"16.1\"", "version: 16.1", 1),
		strings.Replace(text, "serverToken: {secretRef: {provider: lab, key: TOKEN}}, ", "", 1),
		strings.Replace(text, "control-plane:NoSchedule", "control-plane:Never", 1),
		strings.Replace(text, "role: server", "role: agent", 1),
		strings.Replace(text, "  name: lab", "  externalSecrets: {token: {secretRef: {provider: unknown, key: ESO}}}\n  name: lab", 1),
	} {
		if _, err := load(invalid); err == nil {
			t.Fatal("invalid inventory passed schema or provider checks")
		}
	}
	second := text + `  xps:
    role: server
    architecture: amd64
    address: 192.168.10.2
    network: {mac: "02:00:00:00:00:02", prefix: 24, gateway: 192.168.10.254, dns: 192.168.10.254}
`
	const join = "\n    joinToken: {secretRef: {provider: lab, key: JOIN}}"
	agent := strings.Replace(second, "xps:\n    role: server", "xps:\n    role: agent"+join, 1)
	const api = "apiServerHost: 192.168.10."
	shared := strings.Replace(second, api+"1", api+"9", 1)
	for _, valid := range []string{second, agent, shared} {
		if _, err := load(valid); err != nil {
			t.Fatal(err)
		}
	}
	datastore := second[strings.Index(second, "  datastore:"):strings.Index(second, "  updates:")]
	if _, err := load(strings.Replace(agent, datastore, "", 1)); err != nil {
		t.Fatal("SQLite serves one server", err)
	}
	for _, invalid := range []string{
		strings.Replace(second, datastore, "", 1),
		strings.Replace(agent, join, "", 1),
		// One server cannot share its address, and an agent has no API.
		strings.Replace(agent, api+"1", api+"9", 1),
		strings.Replace(agent, api+"1", api+"2", 1),
		strings.Replace(second, "xps:\n    role: server", "xps:\n    role: server"+join, 1),
	} {
		if _, err := load(invalid); err == nil {
			t.Fatal("accepted an invalid second node")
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
