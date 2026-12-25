package host

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/hostupdate"
	"github.com/sphr2k/platform/projects/platform/internal/ssh"
)

// Roles as an operator reads them. The host configuration calls the first two
// server and agent.
const (
	ControlPlane = "control-plane"
	Worker       = "worker"
	EdgeRole     = "edge"
)

// remote runs a shell command as root. Commands never print their input and
// contain no single quotes.
type remote func(ctx context.Context, command string, stdin []byte) (string, error)

// Declared is one machine of the inventory.
type Declared struct {
	Name, Role, Address, Model, Architecture, Image string
	port                                            int
}

// Machines lists the declared hosts: control plane, workers, edge.
func (i Inventory) Machines() []Declared {
	var result []Declared
	for name, node := range i.Hosts.Nodes {
		role := Worker
		if node.Role == "server" {
			role = ControlPlane
		}
		result = append(result, Declared{name, role, node.Address, node.Model, node.Architecture, node.Image, i.Hosts.Defaults.SSH.Port})
	}
	if e := i.Edge; e != nil && e.Name != "" {
		result = append(result, Declared{e.Name, EdgeRole, i.Gateway.Public, e.Model, e.Architecture, e.Image, e.OCI.Port})
	}
	order := []string{ControlPlane, Worker, EdgeRole}
	slices.SortFunc(result, func(a, b Declared) int {
		if a.Role != b.Role {
			return slices.Index(order, a.Role) - slices.Index(order, b.Role)
		}
		return strings.Compare(a.Name, b.Name)
	})
	return result
}

func (i Inventory) host(name string) Declared {
	for _, declared := range i.Machines() {
		if declared.Name == name {
			return declared
		}
	}
	return Declared{}
}

// Connect opens a verified connection as root. The edge brings its own host key.
func (s *Source) Connect(ctx context.Context, inventory Inventory, name string) (remote, func() error, error) {
	declared := inventory.host(name)
	known, err := s.knownHosts()
	if err != nil {
		return nil, nil, err
	}
	forget := func() {}
	if declared.Role == EdgeRole {
		directory, err := os.MkdirTemp("", "platformctl-trust-*")
		if err != nil {
			return nil, nil, err
		}
		forget = func() { os.RemoveAll(directory) }
		known = filepath.Join(directory, "known_hosts")
		address := declared.Address
		if declared.port != 22 {
			address = fmt.Sprintf("[%s]:%d", address, declared.port)
		}
		if err := os.WriteFile(known, []byte(address+" "+inventory.Edge.OCI.HostKey+"\n"), 0o600); err != nil {
			forget()
			return nil, nil, err
		}
	}
	session, err := ssh.Open(ctx, ssh.Target{Address: declared.Address, Port: declared.port, User: inventory.Hosts.Defaults.SSH.User, KnownHosts: known})
	if err != nil {
		forget()
		return nil, nil, err
	}
	run := func(ctx context.Context, command string, stdin []byte) (string, error) {
		if strings.Contains(command, "'") {
			return "", errors.New("remote commands must not contain single quotes")
		}
		out, err := session.Run(ctx, "sudo -n /bin/sh -eu -c '"+command+"'", stdin)
		return strings.TrimSpace(out), err
	}
	return run, func() error { session.Close(); forget(); return nil }, nil
}

const (
	marker      = "/etc/platform-host"
	updateState = "/usr/local/var/lib/platform-update/"
	edgeUpdate  = "/etc/platform-edge-update.json"
	agentBinary = "/usr/lib/platform-agent"
)

// factsScript prints every fact below a heading. It changes nothing.
const factsScript = `for f in ` + marker + ` /etc/kairos-release ` + topologyPath + ` ` + edgeUpdate + ` ` + updateState + `state.json ` + updateState + `edge.json /proc/loadavg /proc/uptime /proc/meminfo; do
if test -f "$f"; then echo "@@ $f"; cat "$f"; echo; fi
done
echo "@@ hostname"; hostname -s
echo "@@ machine"; uname -m
echo "@@ kernel"; uname -r
echo "@@ mode"; ls /run/cos 2>/dev/null || true
echo "@@ mounts"; for m in /oem /usr/local /var/lib/rancher; do if mountpoint -q "$m"; then echo "$m"; fi; done
echo "@@ disk"; df -B1 --output=size,used /usr/local | tail -n 1
echo "@@ programs"; for f in /usr/bin/k3s /usr/sbin/nft; do if test -x "$f"; then echo "$f"; fi; done
echo "@@ active"; for u in k3s.service k3s-agent.service edge-ingress.service systemd-networkd.service platform-server-update.timer platform-edge-update.timer; do if systemctl is-active --quiet "$u"; then echo "$u"; fi; done
echo "@@ failed"; systemctl --failed --no-legend --plain | cut -d " " -f 1
echo "@@ agent"; if test -x ` + agentBinary + `; then ` + agentBinary + ` --build-info || true; fi`

type facts map[string]string

func readFacts(ctx context.Context, run remote) (facts, error) {
	out, err := run(ctx, factsScript, nil)
	if err != nil {
		return nil, err
	}
	result, heading := facts{}, ""
	for _, line := range strings.Split(out, "\n") {
		if next, ok := strings.CutPrefix(line, "@@ "); ok {
			heading = next
			result[heading] = ""
			continue
		}
		result[heading] += line + "\n"
	}
	for heading, text := range result {
		result[heading] = strings.TrimSpace(text)
	}
	return result, nil
}

func (f facts) has(heading, word string) bool {
	return slices.Contains(strings.Fields(f[heading]), word)
}

// mismatch says why this machine must not be managed as the declared one.
func (f facts) mismatch(declared Declared) string {
	machine := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[declared.Architecture]
	name, marked := f[marker]
	mounts := []string{"/oem", "/usr/local"}
	if declared.Role == EdgeRole {
		// The first apply writes the marker of the edge.
		if !marked {
			name = f["hostname"]
		}
		if f.has("programs", "/usr/bin/k3s") {
			return "the edge must not contain k3s"
		}
		if !f.has("programs", "/usr/sbin/nft") {
			return "nftables is missing in the image"
		}
	} else {
		mounts = append(mounts, "/var/lib/rancher")
		if !f.has("programs", "/usr/bin/k3s") {
			return "k3s is missing in the image"
		}
	}
	if name != declared.Name {
		return fmt.Sprintf("the machine calls itself %q", name)
	}
	if f["machine"] != machine {
		return fmt.Sprintf("the machine is %s, the inventory says %s", f["machine"], declared.Architecture)
	}
	if _, ok := f["/etc/kairos-release"]; !ok {
		return "the machine does not run Kairos"
	}
	for _, mode := range []string{"live_mode", "recovery_mode"} {
		if f.has("mode", mode) {
			return "the machine runs in " + strings.TrimSuffix(mode, "_mode") + " mode"
		}
	}
	for _, mount := range mounts {
		if !f.has("mounts", mount) {
			return mount + " is not mounted"
		}
	}
	return ""
}

func (f facts) release(key string) string {
	for _, line := range strings.Split(f["/etc/kairos-release"], "\n") {
		if value, ok := strings.CutPrefix(line, key+"="); ok {
			return strings.Trim(value, `"`)
		}
	}
	return ""
}

func (f facts) journal(role string) *hostupdate.Journal {
	name := "state.json"
	if role == EdgeRole {
		name = "edge.json"
	}
	var journal hostupdate.Journal
	if json.Unmarshal([]byte(f[updateState+name]), &journal) != nil || journal.Installed.Sequence == 0 {
		return nil
	}
	return &journal
}

func (f facts) uptime() time.Duration {
	seconds, _, _ := strings.Cut(f["/proc/uptime"], " ")
	value, _ := strconv.ParseFloat(seconds, 64)
	return time.Duration(value * float64(time.Second))
}

func (f facts) memory() (total, available uint64) {
	for _, line := range strings.Split(f["/proc/meminfo"], "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		value, _ := strconv.ParseUint(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			total = value * 1024
		case "MemAvailable:":
			available = value * 1024
		}
	}
	return total, available
}

func (f facts) disk() (size, used uint64) {
	fields := strings.Fields(f["disk"])
	if len(fields) == 2 {
		size, _ = strconv.ParseUint(fields[0], 10, 64)
		used, _ = strconv.ParseUint(fields[1], 10, 64)
	}
	return size, used
}

// readFiles returns the content of the existing files.
func readFiles(ctx context.Context, run remote, paths []string) (map[string][]byte, error) {
	out, err := run(ctx, `for f in `+strings.Join(paths, " ")+`; do
if test -L "$f"; then echo "$f link"; elif test -f "$f"; then echo "$f file $(base64 -w 0 "$f")"; fi
done`, nil)
	if err != nil {
		return nil, err
	}
	result := map[string][]byte{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if fields[1] == "link" {
			return nil, fmt.Errorf("%s is a symbolic link", fields[0])
		}
		content := []byte{}
		if len(fields) == 3 {
			if content, err = base64.StdEncoding.DecodeString(fields[2]); err != nil {
				return nil, fmt.Errorf("%s: %w", fields[0], err)
			}
		}
		result[fields[0]] = content
	}
	return result, nil
}

// secretState compares a private file without reading it back.
func secretState(ctx context.Context, run remote, path string, value []byte) (string, error) {
	if value == nil {
		return run(ctx, `test ! -L `+path+`; if test -f `+path+`; then echo present; else echo absent; fi`, nil)
	}
	return run(ctx, `test ! -L `+path+`; if test ! -f `+path+`; then echo absent; elif cmp -s - `+path+`; then echo same; else echo differs; fi`, value)
}

// installSecret writes a private file once and never replaces another value.
func installSecret(ctx context.Context, run remote, path string, value []byte) error {
	_, err := run(ctx, installPrefix(path)+`if test -e "$dst"; then cmp -s "$tmp" "$dst" || { echo "another value exists" >&2; exit 1; }; exit 0; fi
mv -fT "$tmp" "$dst"`, value)
	return err
}

// activateStage runs an OEM stage and keeps it only if it succeeded.
func activateStage(ctx context.Context, run remote, path string, stage []byte) error {
	_, err := run(ctx, installPrefix(path)+`kairos-agent run-stage --strict=true --override-cloud-init-paths "$tmp" boot >/dev/null 2>&1 || { echo "the boot stage failed, see the journal of the host" >&2; exit 1; }
mv -fT "$tmp" "$dst"`, stage)
	return err
}

func installPrefix(path string) string {
	return `umask 077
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
}
