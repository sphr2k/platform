package host

import (
	"encoding/base64"
	"net/netip"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/secretref"
	"golang.org/x/crypto/ssh"
)

// Edge is the public machine outside the cluster. Its name is its role.
type Edge struct {
	Architecture string
	Key          secretref.Value `yaml:"wireguardPrivateKey"`
	OCI          struct {
		Port    int    `yaml:"ssh_port"`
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
	if i.Gateway.Worker == "" || i.Platform.Updates.Window.Edge == "" {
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
	return i.Secrets.Providers.Check(e.Key)
}
