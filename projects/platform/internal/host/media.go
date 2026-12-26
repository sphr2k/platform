package host

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// exportMedia writes the configuration that combustion applies on the first
// boot. It contains the way in and no secret: network, SSH access and the name.
// Everything else follows with `apply host`.
func (i Inventory) exportMedia(root, name, to string) (string, error) {
	files, err := i.files(root, name, func(string) (string, bool) { return "", false })
	if err != nil {
		return "", err
	}
	if to == "" {
		to = name + "-media"
	}
	if err := os.Mkdir(to, 0o700); err != nil {
		return "", err
	}
	directory := filepath.Join(to, "combustion")
	if err := os.Mkdir(directory, 0o700); err != nil {
		return "", err
	}
	script := []string{
		"#!/bin/bash",
		"# combustion: network",
		"set -eux",
		"mountpoint -q /root || mount /root",
		"install -d -m 700 /root/.ssh",
		"install -m 600 authorized_keys /root/.ssh/authorized_keys",
		"printf %s " + name + " >" + marker,
		"ln -sf /usr/share/zoneinfo/" + i.Platform.Updates.Window.Timezone + " /etc/localtime",
	}
	network := false
	for _, f := range files {
		if f.secret || !strings.HasPrefix(f.path, "/etc/NetworkManager/") && !strings.HasPrefix(f.path, "/etc/ssh/") &&
			!strings.HasPrefix(f.path, "/etc/systemd/network/") && f.path != "/etc/hostname" {
			continue
		}
		network = network || strings.HasPrefix(f.path, connections)
		// The medium is a FAT file system without modes and with one flat directory.
		short := strings.ReplaceAll(strings.TrimPrefix(f.path, "/etc/"), "/", "_")
		if err := os.WriteFile(filepath.Join(directory, short), f.data, 0o600); err != nil {
			return "", err
		}
		script = append(script, fmt.Sprintf("install -D -m %o %s %s", f.mode, short, f.path))
	}
	if !network {
		return "", errors.New("no network connection for " + name + " below infrastructure/hosts")
	}
	// The first boot resets all units to their presets, so enabling them here alone would not last.
	preset := "enable sshd.service\nenable " + clockWait + "\n"
	for _, unit := range append([]string{"jeos-firstboot.service", updateTimer}, unwanted...) {
		preset += "disable " + unit + "\n"
	}
	if err := os.WriteFile(filepath.Join(directory, "preset"), []byte(preset), 0o600); err != nil {
		return "", err
	}
	script = append(script, "install -D -m 644 preset /etc/systemd/system-preset/00-platform.preset",
		"systemctl enable sshd.service "+clockWait, "systemctl disable jeos-firstboot.service firewalld.service rebootmgr.service "+updateTimer, "")
	keys := strings.Join(i.Hosts.Defaults.SSH.AuthorizedKeys, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(directory, "authorized_keys"), []byte(keys), 0o600); err != nil {
		return "", err
	}
	return to, os.WriteFile(filepath.Join(directory, "script"), []byte(strings.Join(script, "\n")), 0o700)
}
