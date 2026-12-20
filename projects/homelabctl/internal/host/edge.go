package host

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/sphr2k/platform/projects/homelabctl/internal/secretref"
	"golang.org/x/crypto/ssh"
)

type Edge struct {
	Name, Model, Architecture, Image string
	BootstrapCLI                     string                           `yaml:"bootstrapCliSHA256"`
	Key                              secretref.Value                  `yaml:"wireguardPrivateKey"`
	Window                           struct{ Timezone, Start string } `yaml:"maintenanceWindow"`
	OCI                              struct {
		Instance    string `yaml:"instance_id"`
		Region      string
		Compartment string `yaml:"compartment_id"`
		Port        int    `yaml:"ssh_port"`
		HostKey     string `yaml:"ssh_host_key"`
		Address     string `yaml:"wireguard_address"`
		Peer        string `yaml:"wireguard_peer_public_key"`
	}
}

func wireguardKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32 && base64.StdEncoding.EncodeToString(b) == s && strings.Trim(string(b), "\x00") != ""
}

func (i Inventory) validateEdge() error {
	e := i.Edge
	if e == nil || !label.MatchString(e.Name) || i.Hosts.Nodes[e.Name].Role != "" || i.Gateway.Worker == "" {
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

// Check the live attachment independently of the SSH trust pin.
func (i Inventory) checkAttachment(ctx context.Context) error {
	o := i.Edge.OCI
	query := func(args ...string) string {
		b, err := exec.CommandContext(ctx, "oci", append(args, "--region", o.Region, "--raw-output")...).Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	if query("compute", "instance", "get", "--instance-id", o.Instance, "--query", `data."lifecycle-state"`) != "RUNNING" ||
		query("compute", "instance", "list-vnics", "--instance-id", o.Instance, "--compartment-id", o.Compartment, "--query", `data[?"is-primary"]."public-ip" | [0]`) != i.Gateway.Public ||
		query("network", "public-ip", "get", "--public-ip-address", i.Gateway.Public, "--query", "data.lifetime") != "RESERVED" {
		return errors.New("edge instance or reserved IP attachment could not be verified")
	}
	return nil
}

func EdgeCommand(load func() (Inventory, error), root *string, timeout *time.Duration, apply bool) *cobra.Command {
	var tools string
	c := &cobra.Command{Use: "edge", Short: "Check the dedicated OCI ingress host", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		i, err := load()
		if err != nil {
			return err
		}
		if err = i.validateEdge(); err != nil {
			return errors.New("edge bootstrap inventory required")
		}
		e := i.Edge
		if tools != "" && !slotDigest.MatchString(e.BootstrapCLI) {
			return errors.New("verified edge bootstrap CLI pin required")
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), *timeout)
		defer cancel()
		if err = i.checkAttachment(ctx); err != nil {
			return err
		}
		dir, err := os.MkdirTemp("", "edge-trust-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		known := filepath.Join(dir, "known_hosts")
		s := i.Hosts.Defaults.SSH
		s.Port = e.OCI.Port
		addr := i.Gateway.Public
		if s.Port != 22 {
			addr = fmt.Sprintf("[%s]:%d", addr, s.Port)
		}
		if err = os.WriteFile(known, []byte(addr+" "+e.OCI.HostKey+"\n"), 0600); err != nil {
			return err
		}
		run, err := connect(ctx, Node{Address: i.Gateway.Public}, s, known)
		if err != nil {
			return err
		}
		if err = i.reconcileEdge(ctx, *root, apply, run, secretref.Doppler, cmd.OutOrStdout()); err != nil {
			return err
		}
		if tools != "" {
			return installEdgeTools(run, tools, e.BootstrapCLI)
		}
		return nil
	}}
	if apply {
		c.Short = "Reconcile the dedicated OCI ingress host"
		c.Flags().StringVar(&tools, "tools-dir", "", "Optional verified tools for the edge updater handoff")
	}
	return c
}

func (i Inventory) edgeFiles(root, bin string) ([]file, []byte, error) {
	e := i.Edge
	files, err := i.oemFiles(root, e.Name, "edge")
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
	update, err := json.Marshal(map[string]any{"name": e.Name, "model": e.Model, "architecture": e.Architecture, "image": e.Image, "kairosMinor": i.Platform.OS.Version, "timezone": e.Window.Timezone, "window": e.Window.Start, "enabled": e.Image != "" && i.Platform.Updates.Enabled, "wireguardInterface": "wg-ingress", "ingressService": "edge-ingress.service"})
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

func (i Inventory) reconcileEdge(ctx context.Context, root string, apply bool, run remote, get secretref.Lookup, w io.Writer) error {
	e := i.Edge
	bin, err := run(`test "$(hostname -s)" = "`+e.Name+`"
test "$(uname -m)" = x86_64
test -f /etc/kairos-release
test ! -e /run/cos/live_mode
test ! -e /run/cos/recovery_mode
test ! -e /usr/bin/k3s
test ! -e /etc/platform-host || test "$(cat /etc/platform-host)" = "`+e.Name+`"
mountpoint -q /oem
mountpoint -q /usr/local
command -v /usr/sbin/nft`, nil)
	if err != nil {
		return err
	}
	if bin != "/usr/sbin/nft" {
		return errors.New("missing edge nftables binary")
	}
	files, rules, err := i.edgeFiles(root, bin)
	if err != nil {
		return err
	}
	live, err := run("if test -f /etc/edge-ingress.nft; then sha256sum /etc/edge-ingress.nft; fi", nil)
	if err != nil {
		return err
	}
	drift := live != fmt.Sprintf("%x  /etc/edge-ingress.nft", sha256.Sum256(rules))
	var changes []file
	for _, f := range files {
		path := "/oem/" + f.name
		out, err := run("test ! -L "+path+"; if test -f "+path+"; then sha256sum "+path+"; else echo absent; fi", nil)
		if err != nil {
			return err
		}
		if f.name == "90-ingress.yaml" && drift || out != fmt.Sprintf("%x  %s", sha256.Sum256(f.data), path) {
			changes = append(changes, f)
			fmt.Fprintln(w, "reconcile", path)
		}
	}
	if !apply {
		return nil
	}
	if _, err = run(bin+` --check -f -`, rules); err != nil {
		return errors.New("invalid edge nftables configuration")
	}
	key, err := i.Secrets.Providers.Resolve(ctx, e.Key, get)
	if err != nil {
		return err
	}
	if !wireguardKey(string(key)) {
		return errors.New("invalid WireGuard key")
	}
	const dir = "/usr/local/ingress-wireguard"
	const path = dir + "/wg-ingress.key"
	present, err := run("test ! -L "+dir+"; test ! -L "+path+"; if test -f "+path+"; then echo present; fi", nil)
	if err != nil {
		return err
	}
	if present == "present" {
		if _, err = run("cmp -s - "+path, append(key, '\n')); err != nil {
			return errors.New("edge key differs; explicit rotation required")
		}
	} else {
		if _, err = run("install -d -m 0750 -g systemd-network "+dir, nil); err != nil {
			return err
		}
		if err = install(run, path, append(key, '\n'), false); err != nil {
			return errors.New("edge key unavailable or differs; explicit rotation required")
		}
		if _, err = run("chgrp systemd-network "+path+" && chmod 0640 "+path, nil); err != nil {
			return err
		}
	}
	for _, f := range changes {
		if err = install(run, "/oem/"+f.name, f.data, true); err != nil {
			return fmt.Errorf("edge stage %s: %w", f.name, err)
		}
	}
	if _, err = run("if test -f /etc/systemd/system/edge-envoy.service; then systemctl disable --now edge-envoy.service; fi; rm -f /oem/90-envoy.yaml", nil); err != nil {
		return err
	}
	_, err = run("systemctl is-active --quiet edge-ingress.service && /usr/sbin/nft list table ip wg_ingress >/dev/null && systemctl is-active --quiet systemd-networkd.service && grep -Fx PublicKey="+e.OCI.Peer+" /etc/systemd/network/80-wg-ingress.netdev && ip -4 -o addr show dev wg-ingress | grep -F \" "+e.OCI.Address+"/30 \"", nil)
	return err
}
