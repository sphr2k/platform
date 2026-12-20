package host

import (
	"crypto/sha256"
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

// Only for servers predating the image-bundled updater. The transfer is
// volatile. Initialization verifies the signed release on the host.
func bootstrapUpdater(run remote, id string, n Node, dir, slot string) error {
	if !label.MatchString(id) || n.Role != "server" || n.Model != "rpi4" || n.Architecture != "arm64" || !strings.HasPrefix(n.Image, piImage) || !slotDigest.MatchString(strings.TrimPrefix(n.Image, piImage)) || !slotDigest.MatchString(slot) || dir == "" {
		return errors.New("expected Pi server, pinned image, tool directory and measured active slot SHA256")
	}
	guard := preflight(id, n) + `
test ! -e /usr/lib/platform-update/platformctl
test ! -e /usr/local/var/lib/platform-update/state.json
test ! -L /usr/local/var/lib/platform-update/state.json
`
	if _, err := run(guard+`test "$(sha256sum /run/initramfs/cos-state/cOS/active.img | cut -d " " -f1)" = "`+slot+`"`, nil); err != nil {
		return err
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
	for _, tool := range []struct{ name, hash string }{
		{"gh", "0e0c50a8a5793ae2b65bde9bf55644f90da090dac8f94846f4f260b86093d8b9"},
		{"oras", "17ecd52b18b3ebd3afb07e24229c3fd8b8ca0110f9c460878750a42e45f4241e"},
		{"platformctl", "3a9d9ab8cc6c9bcda72db3ebb09ff76bcaab267902b6e8cf0b541e6fad375354"},
	} {
		b, err := os.ReadFile(filepath.Join(dir, tool.name))
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != tool.hash {
			return fmt.Errorf("unverified bootstrap tool %s", tool.name)
		}
		path := work + "/" + tool.name
		if _, err = run(`umask 077; set -C; cat >`+path+`
echo "`+tool.hash+"  "+path+`" | sha256sum -c -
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
	return nil
}

// A pre-updater image needs a volatile timer for the first transition.
// The next image owns its timers. Never start the service directly.
func recordRestore(run remote, id string, n Node, data []byte, now time.Time) error {
	if !label.MatchString(id) || n.Role != "server" || n.Model != "rpi4" || n.Architecture != "arm64" {
		return errors.New("expected Pi server")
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
  if ! systemctl is-active --quiet platform-first-update.timer; then
    systemd-run --unit=platform-first-update --on-calendar="*-*-* 03:00:00 Europe/Berlin" \
      --property=Type=oneshot --property=TimeoutStartSec=52min --property=UMask=0077 \
      --setenv=PATH=/run/platform-updater:/usr/sbin:/usr/bin:/sbin:/bin \
      /run/platform-updater/platformctl host server-update apply --timeout 50m </dev/null
  fi
fi
tmp=$(mktemp .restore.XXXXXXXX)
trap "rm -f -- $tmp" EXIT
cat >"$tmp"
echo "`+fmt.Sprintf("%x", sha256.Sum256(record))+`  $tmp" | sha256sum -c -
mv -fT "$tmp" restore.json`, record)
	return err
}
