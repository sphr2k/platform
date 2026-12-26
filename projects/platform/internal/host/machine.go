package host

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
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
	Name, Role, Address, Architecture string
	// Image is set for the edge only. The nodes update themselves with packages.
	Image string
	user  string
	port  int
}

// Machines lists the declared hosts: control plane, workers, edge.
func (i Inventory) Machines() []Declared {
	var result []Declared
	for name, node := range i.Hosts.Nodes {
		role := Worker
		if node.Role == "server" {
			role = ControlPlane
		}
		result = append(result, Declared{Name: name, Role: role, Address: node.Address, Architecture: node.Architecture, user: i.Hosts.Defaults.SSH.User, port: i.Hosts.Defaults.SSH.Port})
	}
	if e := i.Edge; e != nil && e.Name != "" {
		result = append(result, Declared{Name: e.Name, Role: EdgeRole, Address: i.Gateway.Public, Architecture: e.Architecture, Image: e.Image, user: e.OCI.User, port: e.OCI.Port})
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
	session, err := ssh.Open(ctx, ssh.Target{Address: declared.Address, Port: declared.port, User: declared.user, KnownHosts: known})
	if err != nil {
		forget()
		return nil, nil, err
	}
	shell := "/bin/sh -eu -c "
	if declared.user != "root" {
		shell = "sudo -n " + shell
	}
	run := func(ctx context.Context, command string, stdin []byte) (string, error) {
		if strings.Contains(command, "'") {
			return "", errors.New("remote commands must not contain single quotes")
		}
		out, err := session.Run(ctx, shell+"'"+command+"'", stdin)
		return strings.TrimSpace(out), err
	}
	return run, func() error { session.Close(); forget(); return nil }, nil
}

const (
	marker      = "/etc/platform-host"
	updateState = "/usr/local/var/lib/platform-update/"
	edgeUpdate  = "/etc/platform-edge-update.json"
	updateTimer = "transactional-update.timer"
	clockWait   = "chrony-wait.service"
)

// factsScript prints every fact below a heading. It changes nothing.
const factsScript = `for f in ` + marker + ` /etc/os-release /etc/kairos-release ` + edgeUpdate + ` ` + updateState + `edge.json /proc/loadavg /proc/uptime /proc/meminfo; do
if test -f "$f"; then echo "@@ $f"; cat "$f"; echo; fi
done
echo "@@ hostname"; hostname -s
echo "@@ machine"; uname -m
echo "@@ kernel"; uname -r
echo "@@ mode"; ls /run/cos 2>/dev/null || true
echo "@@ root"; findmnt -no OPTIONS /
echo "@@ mounts"; for m in /oem /usr/local /var; do if mountpoint -q "$m"; then echo "$m"; fi; done
echo "@@ disk"; d=/var; if test -f /etc/kairos-release; then d=/usr/local; fi; df -B1 --output=size,used $d | tail -n 1
echo "@@ programs"; for f in /usr/local/bin/k3s /usr/bin/k3s /usr/sbin/nft; do if test -x "$f"; then echo "$f"; fi; done
echo "@@ packages"; if command -v rpm >/dev/null; then rpm -qa --qf "%{NAME}\n"; fi
echo "@@ active"; for u in ` + units + `; do if systemctl is-active --quiet "$u"; then echo "$u"; fi; done
echo "@@ enabled"; for u in ` + units + `; do if systemctl is-enabled --quiet "$u" 2>/dev/null; then echo "$u"; fi; done
echo "@@ failed"; systemctl --failed --no-legend --plain | cut -d " " -f 1
echo "@@ restart"; if test -e /run/reboot-required; then echo required; fi
echo "@@ agent"; for f in /usr/local/bin/platform-agent /usr/lib/platform-agent; do if test -x "$f"; then "$f" --build-info || true; break; fi; done`

// unwanted units of the image. The first boot turns them on.
var unwanted = []string{
	// Cilium filters the traffic. Both together drop packets of pods.
	"firewalld.service",
	// Only Kured restarts a node.
	"rebootmgr.service",
	"cockpit.socket",
}

const units = "k3s.service k3s-agent.service platform-agent.service " + updateTimer + " " + clockWait + " firewalld.service rebootmgr.service cockpit.socket edge-ingress.service systemd-networkd.service platform-edge-update.timer"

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
func (f facts) mismatch(declared Declared, version string) string {
	machine := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[declared.Architecture]
	name, marked := f[marker]
	if declared.Role == EdgeRole && !marked {
		// The first apply writes the marker of the edge.
		name = f["hostname"]
	}
	if name != declared.Name {
		return fmt.Sprintf("the machine calls itself %q", name)
	}
	if f["machine"] != machine {
		return fmt.Sprintf("the machine is %s, the inventory says %s", f["machine"], declared.Architecture)
	}
	if declared.Role == EdgeRole {
		return f.edgeMismatch()
	}
	if f.release("ID") != "opensuse-leap" || f.release("VARIANT_ID") != "transactional" {
		return "the machine does not run the immutable openSUSE Leap"
	}
	if live := f.release("VERSION_ID"); live != version {
		return fmt.Sprintf("the machine runs openSUSE Leap %s, the inventory says %s", live, version)
	}
	return ""
}

func (f facts) edgeMismatch() string {
	if _, ok := f["/etc/kairos-release"]; !ok {
		return "the machine does not run Kairos"
	}
	if f.has("programs", "/usr/bin/k3s") {
		return "the edge must not contain k3s"
	}
	if !f.has("programs", "/usr/sbin/nft") {
		return "nftables is missing in the image"
	}
	for _, mode := range []string{"live_mode", "recovery_mode"} {
		if f.has("mode", mode) {
			return "the machine runs in " + strings.TrimSuffix(mode, "_mode") + " mode"
		}
	}
	for _, mount := range []string{"/oem", "/usr/local"} {
		if !f.has("mounts", mount) {
			return mount + " is not mounted"
		}
	}
	return ""
}

// release reads a key of the files that name the operating system.
func (f facts) release(key string) string {
	for _, name := range []string{"/etc/kairos-release", "/etc/os-release"} {
		for _, line := range strings.Split(f[name], "\n") {
			if value, ok := strings.CutPrefix(line, key+"="); ok {
				return strings.Trim(value, `"`)
			}
		}
	}
	return ""
}

var snapshotPath = regexp.MustCompile(`subvol=/@/\.snapshots/([0-9]+)/snapshot`)

// snapshot is the number of the running system on a node.
func (f facts) snapshot() string {
	if match := snapshotPath.FindStringSubmatch(f["root"]); match != nil {
		return match[1]
	}
	return ""
}

func (f facts) agent() string {
	var build struct{ Version string }
	_ = json.Unmarshal([]byte(f["agent"]), &build)
	return build.Version
}

// journal is the update journal of the edge.
func (f facts) journal() *hostupdate.Journal {
	var journal hostupdate.Journal
	if json.Unmarshal([]byte(f[updateState+"edge.json"]), &journal) != nil || journal.Installed.Sequence == 0 {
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

// secretState compares a private file without reading it back. A line break at
// the end does not count.
func secretState(ctx context.Context, run remote, path string, value []byte) (string, error) {
	if value == nil {
		return run(ctx, `test ! -L `+path+`; if test -f `+path+`; then echo present; else echo absent; fi`, nil)
	}
	return run(ctx, `test ! -L `+path+`; if test ! -f `+path+`; then echo absent; elif test "$(cat)" = "$(cat `+path+`)"; then echo same; else echo differs; fi`, value)
}

// installSecret writes a private file once and never replaces another value.
func installSecret(ctx context.Context, run remote, path string, value []byte) error {
	_, err := run(ctx, installPrefix(path)+`if test -e "$dst"; then cmp -s "$tmp" "$dst" || { echo "another value exists" >&2; exit 1; }; exit 0; fi
mv -fT "$tmp" "$dst"
if command -v restorecon >/dev/null; then restorecon "$dst"; fi`, value)
	return err
}

// writeFile replaces a file of a node and then runs the command that activates it.
func writeFile(ctx context.Context, run remote, path string, mode fs.FileMode, content []byte, activate string) error {
	_, err := run(ctx, installPrefix(path)+fmt.Sprintf("chmod %o \"$tmp\"\nmv -fT \"$tmp\" \"$dst\"\nrestorecon \"$dst\"\n", mode)+activate, content)
	return err
}

// activateStage runs an OEM stage and keeps it only if it succeeded.
func activateStage(ctx context.Context, run remote, path string, stage []byte) error {
	_, err := run(ctx, installPrefix(path)+`kairos-agent run-stage --strict=true --override-cloud-init-paths "$tmp" boot >/dev/null 2>&1 || { echo "the boot stage failed, see the journal of the host" >&2; exit 1; }
mv -fT "$tmp" "$dst"`, stage)
	return err
}

func installPrefix(path string) string {
	return `dst=` + path + `
umask 022
mkdir -p "$(dirname "$dst")"
umask 077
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
