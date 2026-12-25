package host

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/hostupdate"
)

const piImage = "ghcr.io/sphr2k/platform/kairos-k3s-rpi4@sha256:"

var slotDigest = regexp.MustCompile("^[a-f0-9]{64}$")

const genericImage = "ghcr.io/sphr2k/platform/kairos-k3s@sha256:"

func bootstrapTarget(id string, n Node) bool {
	if !label.MatchString(id) || (n.Role != "server" && n.Role != "agent") {
		return false
	}
	prefix := genericImage
	switch {
	case n.Model == "rpi4" && n.Architecture == "arm64":
		prefix = piImage
	case n.Model == "generic" && n.Architecture == "amd64":
	default:
		return false
	}
	return strings.HasPrefix(n.Image, prefix) && slotDigest.MatchString(strings.TrimPrefix(n.Image, prefix))
}

// bootstrapUpdater starts the update journal of a new node. The agent in its
// image verifies the signed release on the host. The bundled timer does the rest.
func bootstrapUpdater(run remote, id string, n Node, slot string) error {
	if !bootstrapTarget(id, n) || !slotDigest.MatchString(slot) {
		return errors.New("expected inventory host, pinned model image and measured active slot SHA256")
	}
	_, err := run(preflight(id, n)+`
test ! -e /usr/local/var/lib/platform-update/state.json
test ! -L /usr/local/var/lib/platform-update/state.json
test "$(sha256sum /run/initramfs/cos-state/cOS/active.img | cut -d " " -f1)" = "`+slot+`"
/usr/lib/platform-agent server-update initialize `+n.Image, nil)
	return err
}

// A restore record never creates a second reboot authority.
func recordRestore(run remote, id string, n Node, data []byte, now time.Time) error {
	if !bootstrapTarget(id, n) || n.Role != "server" {
		return errors.New("expected control plane")
	}
	record, err := hostupdate.RestoreRecord(data, now, n.Image)
	if err != nil {
		return err
	}
	guard := preflight(id, n) + `
cd /usr/local/var/lib/platform-update
test "$(stat -c %u:%a .)" = 0:700
test -f state.json
test ! -L state.json
`
	state, err := run(guard+"cat state.json", nil)
	if err != nil {
		return err
	}
	var j hostupdate.Journal
	if json.Unmarshal([]byte(state), &j) != nil || j.Pending != nil || j.Installed.Image != n.Image || j.Installed.Sequence == 0 || !slotDigest.MatchString(j.SlotHash) {
		return errors.New("expected initialized idle journal matching inventory")
	}
	_, err = run(guard+`umask 077
exec 9>lock
flock -n 9
test "$(sha256sum state.json | cut -d " " -f1)" = "`+fmt.Sprintf("%x", sha256.Sum256([]byte(state+"\n")))+`"
systemctl is-active --quiet platform-server-update.timer
tmp=$(mktemp .restore.XXXXXXXX)
trap "rm -f -- $tmp" EXIT
cat >"$tmp"
echo "`+fmt.Sprintf("%x", sha256.Sum256(record))+`  $tmp" | sha256sum -c -
mv -fT "$tmp" restore.json`, record)
	return err
}
