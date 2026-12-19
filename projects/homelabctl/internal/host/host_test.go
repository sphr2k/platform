package host

import (
	"bytes"
	"context"
	"errors"
	"github.com/sphr2k/platform/projects/homelabctl/internal/secretref"
	"os"
	"strings"
	"testing"
)

func TestBootstrapIsolation(t *testing.T) {
	var i Inventory
	i.Secrets.Providers = secretref.Providers{"p": {Type: "doppler", Project: "example", Config: "test"}}
	n := Node{Role: "agent"}
	n.K3s.AgentToken.Ref = secretref.Ref{Provider: "p", Key: "TOKEN"}
	i.Hosts.Nodes = map[string]Node{"worker": n}
	value := "K10" + strings.Repeat("a", 64) + "::test-value"
	calls := 0
	get := func(context.Context, secretref.Provider, string) ([]byte, error) { calls++; return []byte(value), nil }
	var log bytes.Buffer
	transmitted := false
	run := func(command string, input []byte) (string, error) {
		if strings.Contains(command, value) {
			t.Fatal("secret on command line")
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
	if calls != 1 || !transmitted || strings.Contains(log.String(), value) {
		t.Fatal("unsafe bootstrap")
	}
	denied := func(string, []byte) (string, error) { return "", errors.New("wrong host") }
	if i.reconcile(t.Context(), "worker", "bootstrap", nil, denied, get, &log) == nil || calls != 1 {
		t.Fatal("lookup before preflight")
	}
}

func TestInventoryAndSeed(t *testing.T) {
	text := `targets:
  k3s: {apiServerHost: 192.168.10.1, context: test}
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
    role: server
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
	seed, err := i.seed("pi")
	if err != nil || !bytes.Contains(seed, []byte("ssh-ed25519")) || bytes.Contains(seed, []byte("TOKEN")) {
		t.Fatal("unexpected seed")
	}
	for _, bad := range []string{strings.Replace(text, "provider: lab", "provider: unknown", 1), strings.Replace(text, "serverToken:", "typo:", 1), strings.Replace(text, "address: 192.168.10.1", "address: 192.168.10.2", 1)} {
		if _, err := load(bad); err == nil {
			t.Fatal("accepted invalid inventory")
		}
	}
}
