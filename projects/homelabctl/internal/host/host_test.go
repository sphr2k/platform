package host

import (
	"bytes"
	"context"
	"errors"
	"github.com/sphr2k/platform/projects/homelabctl/internal/inventory"
	"github.com/sphr2k/platform/projects/homelabctl/internal/secretref"
	"go.yaml.in/yaml/v3"
	"os"
	"strings"
	"testing"
)

func TestBootstrapIsolation(t *testing.T) {
	var i Inventory
	i.Cluster = &inventory.Cluster{API: "192.0.2.17"}
	i.Secrets.Providers = secretref.Providers{"p": {Type: "doppler", Project: "example", Config: "test"}}
	n := Node{Role: "agent"}
	n.K3s.AgentToken.Ref = secretref.Ref{Provider: "p", Key: "TOKEN"}
	i.Hosts.Nodes = map[string]Node{"worker": n}
	value := "K10" + strings.Repeat("a", 64) + "::test-value"
	calls := 0
	get := func(context.Context, secretref.Provider, string) ([]byte, error) { calls++; return []byte(value), nil }
	var log bytes.Buffer
	transmitted, configured := false, false
	run := func(command string, input []byte) (string, error) {
		if strings.Contains(command, value) {
			t.Fatal("secret on command line")
		}
		if string(input) == `{"server":"https://192.0.2.17:6443"}` {
			configured = true
		}
		if string(input) == value {
			transmitted = true
		}
		return "absent", nil
	}
	for _, op := range []string{"diff", "apply", "bootstrap"} {
		err := i.reconcile(t.Context(), "worker", op, []file{{"90-k3s.yaml", []byte("stage")}}, run, get, &log)
		if err != nil {
			t.Fatal(err)
		}
		if op != "bootstrap" && calls != 0 {
			t.Fatal("eager resolution")
		}
	}
	if !configured {
		t.Fatal("missing worker API endpoint")
	}
	if calls != 1 || !transmitted || strings.Contains(log.String(), value) {
		t.Fatal("unsafe bootstrap")
	}
	denied := func(string, []byte) (string, error) { return "", errors.New("wrong host") }
	if i.reconcile(t.Context(), "worker", "bootstrap", nil, denied, get, &log) == nil || calls != 1 {
		t.Fatal("lookup before preflight")
	}
}

func TestInventoryAndSeed(t *testing.T) {
	text := `platform:
  os: {distribution: kairos, version: "4.7"}
  kubernetes: {distribution: k3s, version: "1.34"}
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
      user: kairos
      port: 22
      authorizedKeys: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
  pi:
    role: control-plane
    model: rpi4
    architecture: arm64
    address: 192.168.10.1
    image: ghcr.io/example/pi@sha256:` + strings.Repeat("a", 64) + `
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
	i, err := load(text)
	if err != nil {
		t.Fatal(err)
	}
	checkKubeconfig(t, i)
	for _, invalid := range []string{
		strings.Replace(text, "role: control-plane", "role: control-plane\n    persistentGiB: 256", 1),
		strings.Replace(text, "enabled: true", "enabled: true\n    enabled: false", 1),
		strings.Replace(text, "version: \"4.7\"", "version: 4.7", 1),
		strings.Replace(text, "      serverToken: {secretRef: {provider: lab, key: TOKEN}}\n", "", 1),
		strings.Replace(text, "  name: lab", "  externalSecrets: {token: {secretRef: {provider: unknown, key: ESO}}}\n  name: lab", 1),
	} {
		if _, err := load(invalid); err == nil {
			t.Fatal("invalid inventory passed schema or provider checks")
		}
	}
	seed, err := i.seed("pi")
	if err != nil || !bytes.Contains(seed, []byte("ssh-ed25519")) || bytes.Contains(seed, []byte("TOKEN")) {
		t.Fatal("unexpected seed")
	}
	if bytes.Contains(seed, []byte(".network")) {
		t.Fatal("unexpected static network")
	}
	static := strings.Replace(text, "    role: control-plane", "    network: {mac: '02:00:00:00:00:01', prefix: 24, gateway: 192.168.10.254, dns: 192.168.10.254}\n    role: control-plane", 1)
	inv, err := load(static)
	if err != nil {
		t.Fatal(err)
	}
	seed, err = inv.seed("pi")
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"MACAddress=02:00:00:00:00:01", "Address=192.168.10.1/24", "Gateway=192.168.10.254", "DNS=192.168.10.254", "DHCP=no", "01-pi.network"} {
		if bytes.Count(seed, []byte(part)) != 2 {
			t.Fatal(part)
		}
	}
	for _, value := range []string{"192.168.11.1", "192.168.10.1", "192.168.10.255", "invalid"} {
		if _, err := load(strings.Replace(static, "192.168.10.254", value, 1)); err == nil {
			t.Fatal(value)
		}
	}
	for _, badMAC := range []string{"01:00:00:00:00:01", "*", "00:00:00:00:00:00"} {
		if _, err := load(strings.Replace(static, "02:00:00:00:00:01", badMAC, 1)); err == nil {
			t.Fatal(badMAC)
		}
	}
	for _, bad := range []string{strings.Replace(text, "provider: lab", "provider: unknown", 1), strings.Replace(text, "serverToken:", "typo:", 1), strings.Replace(text, "address: 192.168.10.1", "address: 192.168.10.2", 1)} {
		if _, err := load(bad); err == nil {
			t.Fatal("accepted invalid inventory")
		}
	}
}

func TestUpdateConfigFromRoles(t *testing.T) {
	var i Inventory
	if err := yaml.Unmarshal([]byte("platform: {kubernetes: {version: '1.34'}}"), &i); err != nil {
		t.Fatal(err)
	}
	i.Hosts.Nodes = map[string]Node{"central": {Role: "server", Model: "generic"}, "east": {Role: "agent", Model: "generic"}, "west": {Role: "agent", Model: "rpi4"}}
	s, err := i.updateConfig("central")
	if err != nil || !strings.Contains(string(s), `"east":"generic"`) || !strings.Contains(string(s), `"west":"rpi4"`) {
		t.Fatal(string(s), err)
	}
	w, err := i.updateConfig("west")
	if err != nil || !strings.Contains(string(w), `"Server":"central"`) || strings.Contains(string(w), "east") {
		t.Fatal(string(w), err)
	}
}

func TestRoleTemplates(t *testing.T) {
	var i Inventory
	if err := yaml.Unmarshal([]byte("cluster: {apiServerHost: 192.168.10.1}"), &i); err != nil {
		t.Fatal(err)
	}
	i.Hosts.Nodes = map[string]Node{"central": {Role: "server"}, "east": {Role: "agent"}, "west": {Role: "agent"}}
	root := t.TempDir()
	for _, role := range []string{"control-plane", "worker"} {
		dir := root + "/infrastructure/hosts/" + role + "/oem"
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+"/90-k3s.yaml", []byte("#cloud-config\n# "+role+" {{ cluster.apiServerHost }}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for name, role := range map[string]string{"central": "control-plane", "east": "worker", "west": "worker"} {
		files, err := i.files(root, name)
		if err != nil || len(files) != 1 || string(files[0].data) != "#cloud-config\n# "+role+" 192.168.10.1" {
			t.Fatal(name, err)
		}
	}
}
