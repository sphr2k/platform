package host

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/inventory"
	"github.com/sphr2k/platform/projects/platform/internal/secretref"
	"golang.org/x/crypto/ssh"
)

type Edge struct {
	Name, Model, Architecture, Image string
	Key                              secretref.Value                  `yaml:"wireguardPrivateKey"`
	OS                               inventory.Distribution           `yaml:"os"`
	Window                           struct{ Timezone, Start string } `yaml:"maintenanceWindow"`
	OCI                              struct {
		Port    int    `yaml:"ssh_port"`
		User    string `yaml:"ssh_user"`
		HostKey string `yaml:"ssh_host_key"`
		Address string `yaml:"wireguard_address"`
		Peer    string `yaml:"wireguard_peer_public_key"`
	}
}

func wireguardKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32 && base64.StdEncoding.EncodeToString(b) == s && strings.Trim(string(b), "\x00") != ""
}

func (i Inventory) validateEdge() error {
	e := i.Edge
	if e == nil || !label.MatchString(e.Name) || !label.MatchString(e.OCI.User) || i.Hosts.Nodes[e.Name].Role != "" || i.Gateway.Worker == "" {
		return bad
	}
	a, err := netip.ParseAddr(e.OCI.Address)
	peer, other := netip.ParseAddr(i.Gateway.Address)
	if err != nil || other != nil || !a.Is4() || !a.IsPrivate() || !netip.PrefixFrom(a, 30).Contains(peer) || peer == a || !wireguardKey(e.OCI.Peer) {
		return bad
	}
	key, comment, opts, rest, err := ssh.ParseAuthorizedKey([]byte(e.OCI.HostKey))
	if err != nil || key.Type() != ssh.KeyAlgoED25519 || comment != "" || len(opts) != 0 || len(rest) != 0 || strings.ContainsAny(e.OCI.HostKey, "\n\r") {
		return bad
	}
	if _, err = time.LoadLocation(e.Window.Timezone); err != nil {
		return bad
	}
	return i.Secrets.Providers.Check(e.Key)
}

var filename = regexp.MustCompile("^[0-9]{2}-[a-z0-9-]+[.]yaml$")

// stage is a managed OEM stage of Kairos.
type stage struct {
	name string
	data []byte
}

func (i Inventory) oemFiles(root string) ([]stage, error) {
	path := filepath.Join(root, "infrastructure", "hosts", "edge", "oem")
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	var result []stage
	for _, e := range entries {
		if !filename.MatchString(e.Name()) || !e.Type().IsRegular() {
			return nil, errors.New("invalid managed OEM filename")
		}
		b, err := os.ReadFile(filepath.Join(path, e.Name()))
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(string(b), "#cloud-config\n") {
			return nil, errors.New("expected Kairos cloud-config")
		}
		result = append(result, stage{e.Name(), b})
	}
	return result, nil
}

func (i Inventory) edgeFiles(root, bin string) ([]stage, []byte, error) {
	e := i.Edge
	files, err := i.oemFiles(root)
	if err != nil {
		return nil, nil, err
	}
	data, err := os.ReadFile(filepath.Join(root, "infrastructure", "00-oci-ingress", "ingress.nft"))
	if err != nil {
		return nil, nil, err
	}
	if !strings.Contains(string(data), "WORKER_IP") {
		return nil, nil, bad
	}
	rules := strings.ReplaceAll(string(data), "WORKER_IP", i.Gateway.Address)
	// No Kairos image is built any more. The timer in the image of the edge stays quiet.
	update, err := json.Marshal(map[string]any{"name": e.Name, "model": e.Model, "architecture": e.Architecture, "image": e.Image, "kairosMinor": e.OS.Version, "timezone": e.Window.Timezone, "window": e.Window.Start, "enabled": false, "wireguardInterface": "wg-ingress", "ingressService": "edge-ingress.service"})
	if err != nil {
		return nil, nil, err
	}
	repl := strings.NewReplacer("{{ edge.name }}", e.Name, "{{ edge.update }}", string(update), "{{ edge.address }}", e.OCI.Address, "{{ edge.peer }}", e.OCI.Peer, "{{ gateway.workerAddress }}", i.Gateway.Address, "{{ edge.binary }}", bin, "{{ edge.rules }}", strings.ReplaceAll(strings.TrimSuffix(rules, "\n"), "\n", "\n            "))
	required := map[string]bool{"70-edge.yaml": true, "80-network.yaml": true, "90-ingress.yaml": true}
	for j, f := range files {
		delete(required, f.name)
		content := repl.Replace(string(f.data))
		if strings.Contains(content, "{{") {
			return nil, nil, bad
		}
		files[j].data = []byte(content)
	}
	if len(required) > 0 {
		return nil, nil, errors.New("missing edge OEM stage")
	}
	return files, []byte(rules), nil
}
