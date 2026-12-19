// Package host manages Kairos nodes independently of Kubernetes availability.
package host

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/sphr2k/platform/projects/homelabctl/internal/secretref"
	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strings"
)

type Settings struct {
	User           string
	Port           int
	AuthorizedKeys []string `yaml:"authorizedKeys"`
}
type Node struct {
	Address, Model, Architecture, Role, Image string
	K3s                                       struct {
		ServerToken secretref.Value `yaml:"serverToken,omitempty"`
		AgentToken  secretref.Value `yaml:"agentToken,omitempty"`
		Issuer      secretref.Value `yaml:"oidcIssuer,omitempty"`
		Client      secretref.Value `yaml:"oidcClientID,omitempty"`
	}
}
type Inventory struct {
	Secrets struct{ Providers secretref.Providers }
	Hosts   struct {
		Defaults struct{ SSH Settings }
		Nodes    map[string]Node `yaml:",inline"`
	}
	Targets map[string]struct {
		API   string         `yaml:"apiServerHost"`
		Other map[string]any `yaml:",inline"`
	}
	Other map[string]any `yaml:",inline"`
}

var label = regexp.MustCompile("^[a-z][a-z0-9-]{0,61}[a-z0-9]$")
var image = regexp.MustCompile("^ghcr[.]io/[a-z0-9_./-]+@sha256:[a-f0-9]{64}$")
var bad = errors.New("invalid host inventory")

func Load(file string) (Inventory, error) {
	var inv Inventory
	f, err := os.Open(file)
	if err != nil {
		return inv, err
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if dec.Decode(&inv) != nil || dec.Decode(new(any)) != io.EOF {
		return inv, bad
	}
	return inv, inv.validate()
}
func (i Inventory) validate() error {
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
		if id == "common" || !label.MatchString(id) || err != nil || !a.Is4() || !a.IsPrivate() || seen[n.Address] || !image.MatchString(n.Image) {
			return fmt.Errorf("%w: address or image", bad)
		}
		seen[n.Address] = true
		if !(n.Model == "rpi4" && n.Architecture == "arm64" || n.Model == "generic" && n.Architecture == "amd64") {
			return bad
		}
		refs := []secretref.Value{n.K3s.AgentToken}
		switch n.Role {
		case "server":
			servers++
			if n.Address != i.Targets["k3s"].API || n.K3s.AgentToken == n.K3s.ServerToken {
				return bad
			}
			refs = []secretref.Value{n.K3s.ServerToken, n.K3s.AgentToken, n.K3s.Issuer, n.K3s.Client}
		case "agent":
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
	if servers != 1 {
		return bad
	}
	return nil
}
func (i Inventory) seed(id string) ([]byte, error) {
	s := i.Hosts.Defaults.SSH
	n := i.Hosts.Nodes[id]
	files := []any{map[string]any{"path": "/etc/platform-host", "permissions": 384, "content": id}, map[string]any{"path": "/etc/ssh/sshd_config.d/00-platform.conf", "permissions": 420, "content": fmt.Sprintf("Port %d\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n", s.Port)}}
	stage := map[string]any{"name": "Host access", "files": files, "users": map[string]any{s.User: map[string]any{"groups": []string{"admin"}, "ssh_authorized_keys": s.AuthorizedKeys}}}
	doc := map[string]any{"hostname": id, "stages": map[string]any{"boot": []any{stage}}}
	if n.Model == "generic" {
		doc["install"] = map[string]any{"auto": false}
	}
	var buf bytes.Buffer
	buf.WriteString("#cloud-config\n")
	err := yaml.NewEncoder(&buf).Encode(doc)
	return buf.Bytes(), err
}
