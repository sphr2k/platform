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

	"github.com/sphr2k/platform/projects/platform/internal/ssh"
)

// Roles of the machines. Server and agent are the two modes of k3s.
const (
	Server = "server"
	Agent  = "agent"
)

// remote runs a shell command as root. Commands never print their input and
// contain no single quotes.
//
// Every operation on a host is such a command. All hosts log in as root today, but ssh.user may name
// another user, and SFTP and the D-Bus API of systemd would act as that user, without sudo. D-Bus would
// also be a second channel beside this shell, which the activation of a file needs anyway: it runs in
// the same command as the replacement. The helpers of Rig v2.4 for files, services and packages are shell
// commands themselves, so a plain read or write gains nothing from them. The functions below name what
// they lack for the other operations.
type remote func(ctx context.Context, command string, stdin []byte) (string, error)

// Declared is one machine of the inventory.
type Declared struct {
	Name, Role, Address, Architecture string
	user                              string
	port                              int
	// hostKey is empty for a machine whose key is in the known hosts of the user.
	hostKey string
}

// Machines lists the declared hosts: servers first, then agents.
func (i Inventory) Machines() []Declared {
	var result []Declared
	for name, node := range i.Hosts.Nodes {
		declared := Declared{Name: name, Role: node.Role, Address: node.Address, Architecture: node.Architecture, user: i.Hosts.Defaults.SSH.User, port: i.Hosts.Defaults.SSH.Port}
		if o := node.OCI; o != nil {
			declared.port, declared.hostKey = o.SSHPort, o.SSHHostKey
		}
		result = append(result, declared)
	}
	order := []string{Server, Agent}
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

// Connect opens a verified connection as root. The address of a machine at Oracle is in the tunnel, so the way there
// leads through a server.
func (s *Source) Connect(ctx context.Context, inventory Inventory, name string) (remote, func() error, error) {
	var jumps []Declared
	if inventory.atOracle(name) {
		if jumps = inventory.jumpHosts(); len(jumps) == 0 {
			return nil, nil, errors.New("no server has a tunnel to " + name)
		}
	}
	return s.connect(ctx, inventory.host(name), jumps)
}

func (s *Source) connect(ctx context.Context, declared Declared, jumps []Declared) (remote, func() error, error) {
	known, err := s.KnownHostsFile()
	if err != nil {
		return nil, nil, err
	}
	var through []ssh.Target
	for _, jump := range jumps {
		through = append(through, ssh.Target{Address: jump.Address, Port: jump.port, User: jump.user, KnownHosts: known})
	}
	// A machine at Oracle brings its own host key.
	forget := func() {}
	if declared.hostKey != "" {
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
		if err := os.WriteFile(known, []byte(address+" "+declared.hostKey+"\n"), 0o600); err != nil {
			forget()
			return nil, nil, err
		}
	}
	session, err := ssh.Open(ctx, ssh.Target{Address: declared.Address, Port: declared.port, User: declared.user, KnownHosts: known}, through...)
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
	updateTimer = "transactional-update.timer"
	clockWait   = "chrony-wait.service"
	// datastoreUnit runs T4, the datastore of k3s.
	datastoreUnit = "t4.service"
	serverUnit    = "k3s.service"
	agentUnit     = "k3s-agent.service"
	platformUnit  = "platform-agent.service"
)

// unwanted units of the image. The first boot turns them on.
var unwanted = []string{
	// Cilium filters the traffic. Both together drop packets of pods.
	"firewalld.service",
	// Only Kured restarts a node.
	"rebootmgr.service",
	"cockpit.socket",
}

// The facts cover these units and programs. A plan must not name any other.
var (
	units    = append([]string{serverUnit, agentUnit, datastoreUnit, platformUnit, updateTimer, clockWait}, unwanted...)
	programs = []binary{k3sProgram, t4Program, agentProgram}
)

// factsScript prints every fact below a heading. It changes nothing. Rig cannot list packages, and it
// tells only whether the status of a service says "(running)". That is wrong for timers and for
// services that have finished, and it leaves out enabled and failed units.
var factsScript = `for f in ` + marker + ` /etc/os-release /proc/loadavg /proc/uptime /proc/meminfo; do
if test -f "$f"; then echo "@@ $f"; cat "$f"; echo; fi
done
echo "@@ machine"; uname -m
echo "@@ kernel"; uname -r
echo "@@ root"; findmnt -no OPTIONS /
echo "@@ disk"; df -B1 --output=size,used /var | tail -n 1
echo "@@ programs"; for f in ` + programPaths() + `; do if test -x "$f"; then echo "$f"; fi; done
echo "@@ packages"; if command -v rpm >/dev/null; then rpm -qa --qf "%{NAME}\n"; fi
echo "@@ active"; for u in ` + strings.Join(units, " ") + `; do if systemctl is-active --quiet "$u"; then echo "$u"; fi; done
echo "@@ enabled"; for u in ` + strings.Join(units, " ") + `; do if systemctl is-enabled --quiet "$u" 2>/dev/null; then echo "$u"; fi; done
echo "@@ failed"; systemctl --failed --no-legend --plain | cut -d " " -f 1
echo "@@ restart"; if test -e /run/reboot-required; then echo required; fi
echo "@@ agent"; f=` + agentProgram.path + `; if test -x "$f"; then "$f" --build-info || true; fi`

func programPaths() string {
	var paths []string
	for _, b := range programs {
		paths = append(paths, b.path)
	}
	return strings.Join(paths, " ")
}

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
	if name := f[marker]; name != declared.Name {
		return fmt.Sprintf("the machine calls itself %q", name)
	}
	if f["machine"] != machine {
		return fmt.Sprintf("the machine is %s, the inventory says %s", f["machine"], declared.Architecture)
	}
	if f.release("ID") != "opensuse-leap" || f.release("VARIANT_ID") != "transactional" {
		return "the machine does not run the immutable openSUSE Leap"
	}
	if live := f.release("VERSION_ID"); live != version {
		return fmt.Sprintf("the machine runs openSUSE Leap %s, the inventory says %s", live, version)
	}
	return ""
}

// release reads a key of the file that names the operating system.
func (f facts) release(key string) string {
	for _, line := range strings.Split(f["/etc/os-release"], "\n") {
		if value, ok := strings.CutPrefix(line, key+"="); ok {
			return strings.Trim(value, `"`)
		}
	}
	return ""
}

var snapshotPath = regexp.MustCompile(`subvol=/@/\.snapshots/([0-9]+)/snapshot`)

// snapshot is the number of the running system.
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

// readFiles returns the content of the existing files. One command covers all of them. The file system
// of Rig runs one or more commands for each.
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
// the end does not count. Rig and SFTP cannot compare a file on the host with input.
func secretState(ctx context.Context, run remote, path string, value []byte) (string, error) {
	if value == nil {
		return run(ctx, `test ! -L `+path+`; if test -f `+path+`; then echo present; else echo absent; fi`, nil)
	}
	return run(ctx, `test ! -L `+path+`; if test ! -f `+path+`; then echo absent; elif test "$(cat)" = "$(cat `+path+`)"; then echo same; else echo differs; fi`, value)
}

// containsSecret looks for a value in an existing file, on the host. FileContains of Rig would put the
// value on the command line.
func containsSecret(ctx context.Context, run remote, path, value string) (bool, error) {
	out, err := run(ctx, `value=$(cat); case "$(cat `+path+`)" in *"$value"*) echo yes;; *) echo no;; esac`, []byte(value))
	return out == "yes", err
}

// installSecret writes a private file once, never replaces another value and
// then runs the command that activates it.
func installSecret(ctx context.Context, run remote, path string, value []byte, activate string) error {
	_, err := run(ctx, installPrefix(path)+`if test -e "$dst"; then cmp -s "$tmp" "$dst" || { echo "another value exists" >&2; exit 1; }; exit 0; fi
mv -fT "$tmp" "$dst"
if command -v restorecon >/dev/null; then restorecon "$dst"; fi
`+activate, value)
	return err
}

// writeFile replaces a file and then runs the command that activates it.
func writeFile(ctx context.Context, run remote, path string, mode fs.FileMode, content []byte, activate string) error {
	_, err := run(ctx, installPrefix(path)+fmt.Sprintf("chmod %o \"$tmp\"\nmv -fT \"$tmp\" \"$dst\"\nrestorecon \"$dst\"\n", mode)+activate, content)
	return err
}

// installPrefix writes the input next to the destination. The caller appends the rename and the
// activation, so that all of it is one command that cleans up after itself. WriteFileAtomic of Rig runs
// a command for every step, leaves its temporary file behind if the connection ends and accepts a
// symbolic link as destination. Neither it nor SFTP restores the SELinux label.
func installPrefix(path string) string {
	return `dst=` + path + `
umask 022
mkdir -p "$(dirname "$dst")"
umask 077
test ! -L "$dst"
if test -e "$dst"; then test -f "$dst"; fi
tmp=$(mktemp -d "$(dirname "$dst")/.platform.XXXXXXXX")
work=$tmp
tmp=$work/file
trap "rm -f -- $tmp; rmdir -- $work" EXIT
cat >"$tmp"
chmod 600 "$tmp"
`
}
