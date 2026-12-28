package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// exportMedia writes the official image of openSUSE Leap together with the
// configuration that combustion applies on the first boot. Combustion looks for
// a file system with this label, and nothing else uses the label of the boot
// partition. An additional partition would keep the root partition from growing.
//
// The inventory decides the format: a host at Oracle gets a QCOW2 file for the
// import, a machine at home a raw image for an SD card or a USB device.
func (i Inventory) exportMedia(ctx context.Context, root, name, to string) (path string, err error) {
	files, err := i.combustion(root, name)
	if err != nil {
		return "", err
	}
	imported := i.atOracle(name)
	if to == "" {
		to = name + ".img"
		if imported {
			to = name + ".qcow2"
		}
	}
	target, err := os.OpenFile(to, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	defer func() {
		err = errors.Join(err, target.Close())
		if err != nil {
			os.Remove(to)
		}
	}()
	image := target
	if imported {
		if image, err = os.CreateTemp(filepath.Dir(to), name+".*.img"); err != nil {
			return "", err
		}
		defer os.Remove(image.Name())
		defer image.Close()
	}
	if err := downloadImage(ctx, i.Platform.OS.Version, imageVariant(i.host(name).Architecture, imported), image); err != nil {
		return "", err
	}
	start, err := bootPartition(image)
	if err != nil {
		return "", err
	}
	if err := addDirectory(image, start, "COMBUSTION", "combustion", files); err != nil {
		return "", err
	}
	if imported {
		info, err := image.Stat()
		if err != nil {
			return "", err
		}
		return to, writeQCOW2(target, image, info.Size())
	}
	return to, nil
}

// combustion is the configuration of the first boot. It contains the way in and
// no secret: network, SSH access and the name. Everything else follows with
// `apply host`.
func (i Inventory) combustion(root, name string) ([]mediaFile, error) {
	files, err := i.files(root, name, func(string) (string, bool) { return "", false })
	if err != nil {
		return nil, err
	}
	declared := i.host(name)
	script := []string{
		"#!/bin/bash",
		"set -eux",
		"mountpoint -q /root || mount /root",
		"install -d -m 700 /root/.ssh",
		"install -m 600 authorized_keys /root/.ssh/authorized_keys",
		"printf %s " + name + " >" + marker,
		"ln -sf /usr/share/zoneinfo/" + i.Platform.Updates.Window.Timezone + " /etc/localtime",
	}
	result := []mediaFile{{"authorized_keys", []byte(strings.Join(i.Hosts.Defaults.SSH.AuthorizedKeys, "\n") + "\n")}}
	network := false
	for _, f := range files {
		if f.secret || !strings.HasPrefix(f.path, "/etc/NetworkManager/") && !strings.HasPrefix(f.path, "/etc/ssh/") &&
			!strings.HasPrefix(f.path, "/etc/systemd/network/") && f.path != "/etc/hostname" {
			continue
		}
		network = network || strings.HasPrefix(f.path, connections)
		// The medium has no modes, and combustion gets one flat directory.
		short := strings.ReplaceAll(strings.TrimPrefix(f.path, "/etc/"), "/", "_")
		result = append(result, mediaFile{short, f.data})
		script = append(script, fmt.Sprintf("install -D -m %o %s %s", f.mode, short, f.path))
	}
	// A machine at Oracle gets its address from there.
	if !network && !i.atOracle(name) {
		return nil, errors.New("no network connection for " + name + " below infrastructure/hosts")
	}
	if declared.port != 22 {
		// SELinux lets sshd listen on port 22 only.
		result = append(result, mediaFile{"ssh-port.cil", fmt.Appendf(nil, "(portcon tcp %d (system_u object_r ssh_port_t ((s0) (s0))))\n", declared.port)})
		script = append(script, "semodule -i ssh-port.cil")
	}
	// The first boot resets all units to their presets, so enabling them here alone would not last.
	preset := "enable sshd.service\nenable " + clockWait + "\n"
	for _, unit := range append([]string{"jeos-firstboot.service", updateTimer}, unwanted...) {
		preset += "disable " + unit + "\n"
	}
	script = append(script, "install -D -m 644 preset /etc/systemd/system-preset/00-platform.preset",
		"systemctl enable sshd.service "+clockWait, "systemctl disable jeos-firstboot.service firewalld.service rebootmgr.service "+updateTimer, "")
	return append(result, mediaFile{"preset", []byte(preset)}, mediaFile{"script", []byte(strings.Join(script, "\n"))}), nil
}
