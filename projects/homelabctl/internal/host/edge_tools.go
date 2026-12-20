package host

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const edgeService = `[Unit]
Description=Verify and update standalone Kairos edge
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
UMask=0077
TimeoutStartSec=52min
Environment=PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=/usr/local/bin/platformctl host edge-update scheduled --timeout 50m
`

const edgeTimer = `[Unit]
Description=Check standalone edge approvals

[Timer]
OnBootSec=2min
OnUnitActiveSec=15min

[Install]
WantedBy=timers.target
`

// Stage the first edge-capable CLI independently of the older cluster CLI pin.
// Only the verified handoff operation may transfer timer ownership.
func installEdgeTools(run remote, dir, cliSHA string) error {
	var pins map[string]map[string]string
	if dir == "" || !slotDigest.MatchString(cliSHA) || json.Unmarshal(bootstrapPins, &pins) != nil {
		return errors.New("expected tool directory and verified Linux amd64 edge CLI digest")
	}
	return stageEdgeTools(run, dir, map[string]string{"gh": pins["amd64"]["gh"], "oras": pins["amd64"]["oras"], "platformctl": cliSHA})
}

func stageEdgeTools(run remote, dir string, pins map[string]string) error {
	type artifact struct {
		path, mode string
		data       []byte
	}
	var files []artifact
	for _, name := range []string{"gh", "oras", "platformctl"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != pins[name] {
			return fmt.Errorf("unverified edge bootstrap tool %s", name)
		}
		files = append(files, artifact{"/usr/local/bin/" + name, "0755", data})
	}
	files = append(files, artifact{"/etc/systemd/system/platform-edge-update.service", "0644", []byte(edgeService)}, artifact{"/etc/systemd/system/platform-edge-update.timer", "0644", []byte(edgeTimer)})
	if _, err := run("systemctl is-enabled --quiet kairos-upgrade.timer", nil); err != nil {
		return errors.New("edge staging requires the legacy timer")
	}
	for _, f := range files {
		tmp := f.path + ".stage"
		if _, err := run("install -m "+f.mode+" /dev/stdin "+tmp, f.data); err != nil {
			return err
		}
		got, err := run("sha256sum "+tmp, nil)
		if err != nil || got != fmt.Sprintf("%x  %s", sha256.Sum256(f.data), tmp) {
			return fmt.Errorf("edge staging verification failed for %s", f.path)
		}
		if _, err = run("mv -fT "+tmp+" "+f.path, nil); err != nil {
			return err
		}
	}
	_, err := run("systemctl daemon-reload", nil)
	return err
}
