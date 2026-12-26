package host

import (
	"os"
	"strings"
	"testing"
)

func TestInventory(t *testing.T) {
	text := `platform:
  os: {distribution: leap, version: "16.1"}
  kubernetes: {distribution: k3s, version: "1.35"}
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
		// Charts are rendered for this version.
		strings.Replace(text, "distribution: k3s, version: \"1.35\"", "distribution: k3s", 1),
		strings.Replace(text, "enabled: true", "enabled: true\n    enabled: false", 1),
		strings.Replace(text, "version: \"16.1\"", "version: 16.1", 1),
		strings.Replace(text, "      serverToken: {secretRef: {provider: lab, key: TOKEN}}\n", "", 1),
		strings.Replace(text, "  name: lab", "  externalSecrets: {token: {secretRef: {provider: unknown, key: ESO}}}\n  name: lab", 1),
	} {
		if _, err := load(invalid); err == nil {
			t.Fatal("invalid inventory passed schema or provider checks")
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
