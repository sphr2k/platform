package host

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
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
