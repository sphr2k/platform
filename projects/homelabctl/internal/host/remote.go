package host

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/sphr2k/platform/projects/homelabctl/internal/secretref"
	"github.com/sphr2k/platform/projects/homelabctl/internal/ssh"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

type remote func(command string, stdin []byte) (string, error)
type file struct {
	name string
	data []byte
}

var filename = regexp.MustCompile("^[0-9]{2}-[a-z0-9-]+[.]yaml$")
var safeToken = regexp.MustCompile("^[!-~]+$")
var secure = regexp.MustCompile("^K10[[:xdigit:]]{64}::[^[:space:]]+$")

func (i Inventory) files(root, id string) ([]file, error) {
	role := "worker"
	switch i.Hosts.Nodes[id].Role {
	case "server":
		role = "control-plane"
	case "agent":
	default:
		return nil, bad
	}

	var result []file
	seen := map[string]bool{}
	for _, dir := range []string{"common", role} {
		path := filepath.Join(root, "infrastructure", "hosts", dir, "oem")
		entries, err := os.ReadDir(path)
		if dir == "common" && os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			name := e.Name()
			if !filename.MatchString(name) || seen[name] || !e.Type().IsRegular() {
				return nil, errors.New("invalid or duplicate managed OEM filename")
			}
			seen[name] = true
			b, err := os.ReadFile(filepath.Join(path, name))
			if err != nil {
				return nil, err
			}
			if !strings.HasPrefix(string(b), "#cloud-config\n") {
				return nil, errors.New("expected Kairos cloud-config")
			}
			b = []byte(strings.ReplaceAll(string(b), "{{ cluster.apiServerHost }}", i.Cluster.API))
			if strings.Contains(string(b), "{{ cluster.") {
				return nil, bad
			}
			result = append(result, file{name, b})
		}
	}
	if !seen["90-k3s.yaml"] {
		return nil, errors.New("missing k3s OEM stage")
	}
	slices.SortFunc(result, func(a, b file) int { return strings.Compare(a.name, b.name) })
	return result, nil
}
func (i Inventory) private(ctx context.Context, n Node, get secretref.Lookup) ([]file, error) {
	resolve := func(v secretref.Value) (string, error) {
		b, err := i.Secrets.Providers.Resolve(ctx, v, get)
		return string(b), err
	}
	token := n.K3s.AgentToken
	cfg := map[string]any{"server": "https://" + i.Cluster.API + ":6443"}
	if n.Role == "server" {
		token = n.K3s.ServerToken
		issuer, client, err := i.oidc(ctx, n, get)
		if err != nil {
			return nil, err
		}
		cfg = map[string]any{"kube-apiserver-arg": []string{"oidc-issuer-url=" + issuer, "oidc-client-id=" + client}}
	}
	value, err := resolve(token)
	if err != nil {
		return nil, err
	}
	if !safeToken.MatchString(value) || n.Role == "agent" && !secure.MatchString(value) {
		return nil, errors.New("invalid k3s token")
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	result := []file{{n.Role + "-token", []byte(value)}, {"90-private.yaml", data}}
	if n.Role == "server" {
		join, err := resolve(n.K3s.AgentToken)
		if err != nil {
			return nil, err
		}
		if !safeToken.MatchString(join) || join == value {
			return nil, errors.New("expected distinct agent credential")
		}
		result = append(result, file{"agent-token", []byte(join)})
	}
	return result, nil
}
func connect(ctx context.Context, n Node, s Settings, known string) (remote, error) {
	return connectWithTimeout(ctx, n, s, known, 90*time.Second)
}
func connectWithTimeout(ctx context.Context, n Node, s Settings, known string, limit time.Duration) (remote, error) {
	info, err := os.Stat(known)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, errors.New("a verified known_hosts file is required")
	}
	client := ssh.Client{AgentOnly: true, KnownHosts: known, User: s.User, Port: s.Port, DialTimeout: 10 * time.Second}
	return func(command string, b []byte) (string, error) {
		out, err := client.Run(ctx, n.Address, s.User, "sudo -n /bin/sh -eu -c '"+command+"'", b, limit)
		if err != nil {
			return "", errors.New("Rig host operation failed; check host identity, sudo and Kairos state")
		}
		return strings.TrimSpace(out), nil
	}, nil
}
func preflight(id string, n Node) string {
	arch := "x86_64"
	if n.Architecture == "arm64" {
		arch = "aarch64"
	}
	return fmt.Sprintf(`test "$(cat /etc/platform-host)" = "%s"
test "$(uname -m)" = "%s"
test -x /usr/bin/k3s
test -f /etc/kairos-release
test ! -e /run/cos/live_mode
test ! -e /run/cos/recovery_mode
test ! -e /var/lib/incus
! systemctl is-active --quiet incus.service || exit 1
mountpoint -q /oem
mountpoint -q /var/lib/rancher
mountpoint -q /usr/local`, id, arch)
}
func install(run remote, path string, data []byte, stage bool) error {
	command := `umask 077
dst=` + path + `
mkdir -p "$(dirname "$dst")"
test ! -L "$dst"
if test -e "$dst"; then test -f "$dst"; fi
tmp=$(mktemp -d "$(dirname "$dst")/.platform.XXXXXXXX")
work=$tmp
tmp=$work/stage.yaml
trap "rm -f -- $tmp; rmdir -- $work" EXIT
cat >"$tmp"
chmod 600 "$tmp"
`
	if stage {
		command += `kairos-agent run-stage --strict=true --override-cloud-init-paths "$tmp" boot >/dev/null 2>&1
`
	} else {
		command += `if test -e "$dst"; then cmp -s "$tmp" "$dst" || exit 1; fi
`
	}
	_, err := run(command+`mv -fT "$tmp" "$dst"`, data)
	return err
}
func (i Inventory) reconcile(ctx context.Context, id, op string, desired []file, run remote, get secretref.Lookup, w io.Writer) error {
	n := i.Hosts.Nodes[id]
	if _, err := run(preflight(id, n), nil); err != nil {
		return err
	}
	var changes []file
	for _, f := range desired {
		path := "/oem/" + f.name
		out, err := run("test ! -L "+path+"; if test -f "+path+"; then sha256sum "+path+"; else echo absent; fi", nil)
		if err != nil {
			return err
		}
		if out == fmt.Sprintf("%x  %s", sha256.Sum256(f.data), path) {
			continue
		}
		fmt.Fprintln(w, "update", path)
		changes = append(changes, f)
	}
	if op == "diff" {
		return nil
	}
	if op == "bootstrap" {
		private, err := i.private(ctx, n, get)
		if err != nil {
			return err
		}
		for _, f := range private {
			if err := install(run, "/var/lib/rancher/k3s/"+f.name, f.data, false); err != nil {
				return fmt.Errorf("install %s (existing credentials must match): %w", f.name, err)
			}
		}
	}
	for _, f := range changes {
		if err := install(run, "/oem/"+f.name, f.data, true); err != nil {
			return fmt.Errorf("activate %s: %w", f.name, err)
		}
	}
	if op == "bootstrap" {
		service := "k3s"
		if n.Role == "agent" {
			service = "k3s-agent"
		}
		_, err := run("install -D -m 0600 /var/lib/rancher/k3s/90-private.yaml /etc/rancher/k3s/config.yaml.d/90-private.yaml && systemctl start "+service+".service && systemctl is-active --quiet "+service+".service", nil)
		return err
	}
	return nil
}

func (i Inventory) oidc(ctx context.Context, n Node, get secretref.Lookup) (string, string, error) {
	iss, err := i.Secrets.Providers.Resolve(ctx, n.K3s.Issuer, get)
	if err != nil {
		return "", "", err
	}
	cid, err := i.Secrets.Providers.Resolve(ctx, n.K3s.Client, get)
	if err != nil {
		return "", "", err
	}
	issuer, client := string(iss), string(cid)
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !safeToken.MatchString(issuer) || !safeToken.MatchString(client) {
		return "", "", errors.New("invalid OIDC configuration")
	}
	return issuer, client, nil
}
