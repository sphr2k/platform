package inventory

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/secretref"
)

// Router is the LANCOM router of the site. Only the accesses below VPN are managed.
type Router struct {
	Address, User string
	Password      secretref.Value
	VPN           map[string]VPN `yaml:"vpn"`
}

// VPN is one IKEv2 access with a pre-shared key. One device uses it at a time.
type VPN struct {
	// Hostname is the public name of the router and its identity.
	Hostname string
	// ClientID is the identity of the device, in the form of an email address.
	ClientID string `yaml:"clientID"`
	// ClientPool is the range of addresses for the device, first-last.
	ClientPool string `yaml:"clientPool"`
	// Networks are reachable through the tunnel.
	Networks []string
	PSK      secretref.Value `yaml:"psk"`
}

// Pool returns the first and the last address for clients.
func (v VPN) Pool() (first, last netip.Addr, err error) {
	from, to, _ := strings.Cut(v.ClientPool, "-")
	first, err = netip.ParseAddr(from)
	if err == nil {
		last, err = netip.ParseAddr(to)
	}
	if err != nil || !first.Is4() || !last.Is4() || last.Less(first) {
		return first, last, errors.New("invalid clientPool")
	}
	return first, last, nil
}

// Validate checks what the schema cannot express.
func (r Router) Validate(providers secretref.Providers) error {
	bad := errors.New("invalid router")
	if address, err := netip.ParseAddr(r.Address); err != nil || !address.IsPrivate() {
		return bad
	}
	if err := providers.Check(r.Password); err != nil {
		return err
	}
	for name, vpn := range r.VPN {
		// DEFAULT is an entry of the router itself.
		if name == "default" {
			return bad
		}
		if _, _, err := vpn.Pool(); err != nil {
			return err
		}
		for _, network := range vpn.Networks {
			if prefix, err := netip.ParsePrefix(network); err != nil || prefix.Masked() != prefix {
				return bad
			}
		}
		if err := providers.Check(vpn.PSK); err != nil {
			return err
		}
	}
	return nil
}
