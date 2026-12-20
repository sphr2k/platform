package host

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/sphr2k/platform/projects/homelabctl/internal/hostupdate"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const piImage = "ghcr.io/sphr2k/platform/kairos-k3s-rpi4@sha256:"

var slotDigest = regexp.MustCompile("^[a-f0-9]{64}$")

const genericImage = "ghcr.io/sphr2k/platform/kairos-k3s@sha256:"

// Extracted binary digests from verified Linux releases. The remote CLI
// must already support role-based tick before it can be pinned here.
//
//go:embed bootstrap-tools.json
var bootstrapPins []byte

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

// Only for hosts predating the image-bundled updater. Initialization
// verifies the signed release on the host before arming a volatile timer.
func bootstrapUpdater(run remote, id string, n Node, dir, slot string) error {
	if !bootstrapTarget(id, n) || !slotDigest.MatchString(slot) || dir == "" {
		return errors.New("expected inventory host, pinned model image, tool directory and measured active slot SHA256")
	}
	var pins map[string]map[string]string
	if json.Unmarshal(bootstrapPins, &pins) != nil {
		return errors.New("invalid updater tool pins")
	}
	return installBootstrapTools(run, id, n, dir, slot, pins[n.Architecture])
}

func installBootstrapTools(run remote, id string, n Node, dir, slot string, pins map[string]string) error {
	guard := preflight(id, n) + `
test ! -e /usr/lib/platform-update/platformctl
test ! -e /usr/local/var/lib/platform-update/state.json
test ! -L /usr/local/var/lib/platform-update/state.json
`
	if _, err := run(guard+`test "$(sha256sum /run/initramfs/cos-state/cOS/active.img | cut -d " " -f1)" = "`+slot+`"`, nil); err != nil {
		return err
	}
	names := []string{"gh", "oras", "platformctl"}
	for _, name := range names {
		if !slotDigest.MatchString(pins[name]) {
			return fmt.Errorf("missing verified %s bootstrap pin for %s", name, n.Architecture)
		}
	}
	const work = "/run/platform-updater"
	if _, err := run(guard+"umask 077; mkdir -m 700 "+work, nil); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = run("rm -f -- "+work+"/gh "+work+"/oras "+work+"/platformctl; rmdir -- "+work, nil)
		}
	}()
	for _, name := range names {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != pins[name] {
			return fmt.Errorf("unverified bootstrap tool %s", name)
		}
		path := work + "/" + name
		if _, err = run(`umask 077; set -C; cat >`+path+`
echo "`+pins[name]+"  "+path+`" | sha256sum -c -
chmod 700 `+path, b); err != nil {
			return err
		}
	}
	_, err := run(guard+`export PATH=`+work+`:/usr/sbin:/usr/bin:/sbin:/bin
platformctl host server-update initialize `+n.Image+` --timeout 5m`, nil)
	if err != nil {
		return err
	}
	committed = true
	return armFirstTick(run)
}

func armFirstTick(run remote) error {
	_, err := run(`systemd-run --unit=platform-first-update --on-calendar="*-*-* *:0/5:00" \
  --property=Type=oneshot --property=TimeoutStartSec=52min --property=UMask=0077 \
  --setenv=PATH=/run/platform-updater:/usr/sbin:/usr/bin:/sbin:/bin \
  /run/platform-updater/platformctl host server-update tick --timeout 50m`, nil)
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
if test -x /usr/lib/platform-update/platformctl; then
  systemctl is-active --quiet platform-server-update.timer
else
  test -x /run/platform-updater/platformctl
  systemctl is-active --quiet platform-first-update.timer
fi
tmp=$(mktemp .restore.XXXXXXXX)
trap "rm -f -- $tmp" EXIT
cat >"$tmp"
echo "`+fmt.Sprintf("%x", sha256.Sum256(record))+`  $tmp" | sha256sum -c -
mv -fT "$tmp" restore.json`, record)
	return err
}
