package host

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
)

// The legacy address is deliberately independent from the destination.
// Never reuse this connection for bootstrap or OEM activation.
func migrationSource(target Node, address, user string, settings Settings) (Node, Settings, error) {
	a, err := netip.ParseAddr(address)
	if target.Role != "agent" || target.Model != "generic" || target.Architecture != "amd64" ||
		err != nil || !a.Is4() || !a.IsPrivate() || address == target.Address || !label.MatchString(user) {
		return Node{}, Settings{}, errors.New("expected a generic amd64 agent and a distinct private source IPv4 address and user")
	}
	settings.User = user
	return Node{Address: address}, settings, nil
}

const auditScript = `test "$(uname -m)" = x86_64
test -f /etc/kairos-release
test ! -e /run/cos/live_mode
test ! -e /run/cos/recovery_mode
grep -qw root=LABEL=COS_ACTIVE /proc/cmdline
test -s /run/initramfs/cos-state/cOS/active.img
command -v kairos-agent >/dev/null
mountpoint -q /oem
mountpoint -q /var/lib/incus
mountpoint -q /usr/local
systemctl is-active --quiet incus.service
echo "Source layout (bytes)"
lsblk -b -o NAME,TYPE,SIZE,FSTYPE,LABEL,MOUNTPOINTS
df -B1 /run/initramfs/cos-state /oem /usr/local /var/lib/incus
echo "OEM entries (names only)"
find /oem -mindepth 1 -maxdepth 1 -printf "%f\n"
echo "Legacy timer"
systemctl show kairos-upgrade.timer -p LoadState -p ActiveState -p UnitFileState
server=$(timeout 10 incus query /1.0)
printf "%s" "$server" | jq -er '.environment.server_clustered | if type == "boolean" then "clustered=\(.)" else error("unknown cluster state") end'
instances=$(timeout 15 incus list --all-projects --format json)
printf "%s" "$instances" | jq -er 'if type == "array" and all(.[]; (.status | type) == "string") then "instances=\(length) non_stopped=\(map(select(.status != "Stopped")) | length)" else error("unknown workload state") end'
`

func auditMigration(run remote, out io.Writer) error {
	report, err := run("/bin/sh -eu -s", []byte(auditScript))
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, report, "Inventory only. Migration remains blocked pending restore, continuity and recovery verification.")
	return err
}
