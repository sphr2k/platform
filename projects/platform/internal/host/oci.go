package host

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/secretref"
	"golang.org/x/crypto/ssh"
)

// OCI is what only a node at Oracle has. Its network comes from there.
type OCI struct {
	// PrivateAddress is the address on the network card. Oracle maps the public one to it.
	PrivateAddress string `yaml:"privateAddress"`
	// PublicAddress is where the servers open their tunnels. It is unknown until the machine exists.
	PublicAddress string `yaml:"publicAddress"`
	SSHPort       int    `yaml:"sshPort"`
	// SSHHostKey is unknown until the first boot. Without it, the known hosts of the user count.
	SSHHostKey string `yaml:"sshHostKey"`
}

// WireGuard is the end of a static tunnel on a node.
type WireGuard struct {
	// Address in the tunnel. A node at Oracle has none here, because its address is the one in the tunnel.
	Address    string
	PublicKey  string          `yaml:"publicKey"`
	PrivateKey secretref.Value `yaml:"privateKey"`
}

// tunnelAddress is empty for a node without a tunnel.
func (n Node) tunnelAddress() string {
	if n.WireGuard == nil {
		return ""
	}
	if n.OCI != nil {
		return n.Address
	}
	return n.WireGuard.Address
}

// jumpHosts lists the servers with a tunnel. SSH reaches a machine at Oracle only through one of them.
func (i Inventory) jumpHosts() []Declared {
	return slices.DeleteFunc(i.Machines(), func(d Declared) bool { return d.Role != Server || i.Hosts.Nodes[d.Name].WireGuard == nil })
}

// atOracle is true for a machine that starts from an imported image.
func (i Inventory) atOracle(name string) bool {
	return i.Hosts.Nodes[name].OCI != nil
}

// validateRemote checks the tunnel and the values of Oracle. claim fails for an address or a key that is in use.
func (i Inventory) validateRemote(id string, claim func(string) bool) error {
	n := i.Hosts.Nodes[id]
	if w := n.WireGuard; w != nil {
		if (w.Address == "") != (n.OCI != nil) || w.Address != "" && (!private(w.Address) || !claim(w.Address)) {
			return fmt.Errorf("%w: tunnel address of %s", bad, id)
		}
		if !wireguardKey(w.PublicKey) || !claim(w.PublicKey) {
			return fmt.Errorf("%w: WireGuard key of %s", bad, id)
		}
		if err := i.Secrets.Providers.Check(w.PrivateKey); err != nil {
			return err
		}
	}
	if o := n.OCI; o != nil {
		if n.Role != Agent || n.WireGuard == nil || !private(o.PrivateAddress) || !claim(o.PrivateAddress) {
			return fmt.Errorf("%w: %s at Oracle must be an agent with a tunnel and its own private address", bad, id)
		}
		if a, err := netip.ParseAddr(o.PublicAddress); o.PublicAddress != "" && (err != nil || !a.Is4() || a.IsPrivate() || !a.IsGlobalUnicast() || !claim(o.PublicAddress)) {
			return fmt.Errorf("%w: public address of %s", bad, id)
		}
		if o.SSHHostKey != "" && !hostKey(o.SSHHostKey) {
			return fmt.Errorf("%w: SSH host key of %s", bad, id)
		}
	}
	return nil
}

func private(address string) bool {
	a, err := netip.ParseAddr(address)
	return err == nil && a.Is4() && a.IsPrivate()
}

func wireguardKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32 && base64.StdEncoding.EncodeToString(b) == s && strings.Trim(string(b), "\x00") != ""
}

func hostKey(line string) bool {
	key, comment, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	return err == nil && key.Type() == ssh.KeyAlgoED25519 && comment == "" && len(opts) == 0 && len(rest) == 0 && !strings.ContainsAny(line, "\n\r")
}
