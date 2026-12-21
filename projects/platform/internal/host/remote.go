package host

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/sphr2k/platform/projects/platform/internal/secretref"
	"github.com/sphr2k/platform/projects/platform/internal/ssh"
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

	return i.oemFiles(root, id, role)
}
func (i Inventory) oemFiles(root, id, role string) ([]file, error) {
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
			if name == "91-imageguard.yaml" && role == "edge" {
				continue
			}
			if name == "95-wg-ingress.yaml" && i.Gateway.Worker != id {
				continue
			}
			seen[name] = true
			b, err := os.ReadFile(filepath.Join(path, name))
			if err != nil {
				return nil, err
			}
			if !strings.HasPrefix(string(b), "#cloud-config\n") {
				return nil, errors.New("expected Kairos cloud-config")
			}
			if name == "91-imageguard.yaml" {
				b, err = renderSeed(root, b)
				if err != nil {
					return nil, err
				}
			}
			b = []byte(strings.ReplaceAll(string(b), "{{ cluster.apiServerHost }}", i.Cluster.API))
			if name == "90-k3s.yaml" {
				b = []byte(strings.ReplaceAll(string(b), "{{ placement.labels }}", i.registrationLabels(id)))
			}
			if name == "95-wg-ingress.yaml" {
				b = []byte(strings.NewReplacer("{{ gateway.publicIPv4 }}", i.Gateway.Public, "{{ gateway.workerAddress }}", i.Gateway.Address).Replace(string(b)))
			}
			if role == "edge" {
				result = append(result, file{name, b})
				continue
			}
			if strings.Contains(string(b), "{{ cluster.") || strings.Contains(string(b), "{{ gateway.") {
				return nil, bad
			}
			result = append(result, file{name, b})
		}
	}
	if role != "edge" && !seen["90-k3s.yaml"] {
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
		command += `if test -e "$dst"; then cmp -s "$tmp" "$dst" || exit 1; exit 0; fi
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
	if n.LVM != nil && (op == "bootstrap" || op == "diff") {
		if n.Role != "agent" {
			return bad
		}
		if err := n.LVM.ensure(run, op == "bootstrap", w); err != nil {
			return err
		}
	}
	service := "k3s.service"
	if n.Role == "agent" {
		service = "k3s-agent.service"
	}
	// An OEM file can already match while the original k3s process still uses old flags.
	const marker = "/run/platformctl-k3s-restart"
	status, err := run("if systemctl is-active --quiet "+service+"; then systemctl show -p InvocationID --value "+service+"; if test -f "+marker+"; then cat "+marker+"; fi; fi", nil)
	if err != nil {
		return err
	}
	invocation, pending, _ := strings.Cut(status, "\n")
	if invocation != "" && pending == invocation {
		fmt.Fprintln(w, "restart required", service, "(previous OEM change)")
	}
	desired, topologyDrift, err := i.updateTopology(id, desired, run)
	if err != nil {
		return err
	}
	var changes []file
	for _, f := range desired {
		path := "/oem/" + f.name
		out, err := remoteHash(run, path)
		if err != nil {
			return err
		}
		if out == fmt.Sprintf("%x  %s", sha256.Sum256(f.data), path) && !(topologyDrift && f.name == topologyStage) {
			fmt.Fprintln(w, "unchanged", path)
			continue
		}
		state := "drifted"
		if out == "absent" {
			state = "missing"
		}
		fmt.Fprintln(w, state, path)
		if f.name == "90-k3s.yaml" && invocation != "" {
			fmt.Fprintln(w, "restart required", service, "after OEM change")
		}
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
				return fmt.Errorf("install %s (differing credentials require explicit rotation): %w", f.name, err)
			}
		}
	}
	for _, f := range changes {
		if f.name == "90-k3s.yaml" && invocation != "" {
			if _, err := run("umask 077; cat >"+marker, []byte(invocation)); err != nil {
				return err
			}
		}
		if err := install(run, "/oem/"+f.name, f.data, true); err != nil {
			return fmt.Errorf("activate %s: %w", f.name, err)
		}
	}
	if op == "bootstrap" {
		_, err := run("systemctl start "+service+" && systemctl is-active --quiet "+service, nil)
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
