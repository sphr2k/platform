package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

type hostCheckpointState struct {
	Paths    []string          `json:"paths"`
	Existing []string          `json:"existing"`
	Packages map[string]string `json:"packages,omitempty"`
}

func (h *hostOps) checkpointHost(ctx context.Context) error {
	root := previousRoot + "/config"
	if err := h.fs.RemoveAll(root); err != nil {
		return err
	}
	if err := h.fs.MkdirAll(root, 0700); err != nil {
		return err
	}
	checkpoint := hostCheckpointState{Paths: []string{"/etc/systemd/system/kubelet.service.d/90-homelab.conf", "/var/lib/kubelet/config.yaml"}}
	for _, path := range checkpoint.Paths {
		if _, err := h.fs.Stat(path); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		if err := h.copyFile(ctx, path, filepath.Join(root, path[1:])); err != nil {
			return err
		}
		checkpoint.Existing = append(checkpoint.Existing, path)
	}
	checkpoint.Packages = map[string]string{}
	declaration, err := h.fs.ReadFile(hostRoot + "/oracle.toml")
	if err != nil {
		return err
	}
	var oracle oracleDeclaration
	if _, err = toml.Decode(string(declaration), &oracle); err != nil {
		return err
	}
	for name := range oracle.Packages {
		v, e := h.command(ctx, nil, "dpkg-query", "-W", "-f=${Version} ${db:Status-Status}", name)
		if e == nil && strings.HasSuffix(v, " installed") {
			checkpoint.Packages[name] = strings.TrimSuffix(v, " installed")
		} else {
			checkpoint.Packages[name] = ""
		}
	}
	data, err := json.Marshal(checkpoint)
	if err != nil {
		return err
	}
	return h.writeFile(root+"/manifest.json", data, 0600)
}

func componentBinaries(component string) ([]string, error) {
	switch component {
	case componentKubelet, componentCRIO, componentRunc, componentCrictl, componentFabrik:
		return []string{component}, nil
	default:
		return nil, fmt.Errorf("unknown component %q", component)
	}
}

func (h *hostOps) activateHost(ctx context.Context, components []string) error {
	for _, component := range components {
		names, err := componentBinaries(component)
		if err != nil {
			return err
		}
		for _, name := range names {
			path := "/usr/bin/" + name
			if component == componentFabrik {
				path, err = h.command(ctx, nil, "mise", "-C", hostRoot, "which", name)
				if err != nil {
					return err
				}
			}
			info, err := h.fs.Stat(path)
			if err != nil {
				return err
			}
			if info.Mode().Perm()&0111 == 0 {
				return fmt.Errorf("%s is not executable", name)
			}
			if component != componentFabrik {
				continue
			}
			target := "/usr/local/bin/" + name
			if _, err = h.fs.Stat(target); err == nil {
				if err = h.copyFile(ctx, target, previousRoot+"/"+name); err != nil {
					return err
				}
			} else if !os.IsNotExist(err) {
				return err
			}
			if err = h.replaceLink(ctx, path, target); err != nil {
				return err
			}
		}
		if component != componentKubelet && component != componentCRIO {
			continue
		}
		if _, err = h.command(ctx, nil, "systemctl", "daemon-reload"); err != nil {
			return err
		}
		if _, err = h.command(ctx, nil, "systemctl", "restart", component); err != nil {
			return err
		}
		if err = h.waitHostService(ctx, component); err != nil {
			return err
		}
		if _, err = h.command(ctx, nil, "systemctl", "enable", component); err != nil {
			return err
		}
	}
	return nil
}

func (h *hostOps) recoverHost(ctx context.Context, components []string) error {
	data, err := h.fs.ReadFile(previousRoot + "/config/manifest.json")
	if err != nil {
		return err
	}
	var checkpoint hostCheckpointState
	if err = json.Unmarshal(data, &checkpoint); err != nil {
		return err
	}
	for name, previous := range checkpoint.Packages {
		v, e := h.command(ctx, nil, "dpkg-query", "-W", "-f=${Version} ${db:Status-Status}", name)
		current := ""
		if e == nil && strings.HasSuffix(v, " installed") {
			current = strings.TrimSuffix(v, " installed")
		}
		if current != previous {
			return fmt.Errorf("Oracle package %s changed (%s -> %s); automatic package rollback is not supported; restore packages explicitly or fix and rerun apply", name, previous, current)
		}
	}

	for _, path := range checkpoint.Paths {
		if contains(checkpoint.Existing, path) {
			if err = h.copyFile(ctx, filepath.Join(previousRoot, "config", path[1:]), path); err != nil {
				return err
			}
		} else if err = h.fs.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	for _, component := range components {
		if component != componentFabrik {
			continue
		}
		names, err := componentBinaries(component)
		if err != nil {
			return err
		}
		for _, name := range names {
			path := previousRoot + "/" + name
			if _, err = h.fs.Stat(path); os.IsNotExist(err) {
				continue
			} else if err != nil {
				return err
			}
			if err = h.copyFile(ctx, path, "/usr/local/bin/"+name); err != nil {
				return err
			}
		}
	}
	if _, err = h.command(ctx, nil, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	for _, component := range components {
		if component != componentKubelet && component != componentCRIO {
			continue
		}
		if _, err = h.command(ctx, nil, "systemctl", "restart", component); err != nil {
			return err
		}
		if err = h.waitHostService(ctx, component); err != nil {
			return err
		}
	}
	return nil
}

func (h *hostOps) waitHostService(ctx context.Context, component string) error {
	for range 10 {
		_, err := h.command(ctx, nil, "systemctl", "is-active", "--quiet", component)
		if err == nil && component == componentKubelet {
			_, err = h.command(ctx, nil, "curl", "--fail", "--silent", "--max-time", "1", "http://127.0.0.1:10248/healthz")
		}
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("%s did not become healthy", component)
}

func (h *hostOps) copyFile(ctx context.Context, source, target string) error {
	if err := h.fs.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	temp, err := h.fs.CreateTemp(filepath.Dir(target), ".homelab-copy-")
	if err != nil {
		return err
	}
	defer func() { _ = h.fs.RemoveAll(temp) }()
	if err = h.fs.Remove(temp); err != nil {
		return err
	}
	if _, err = h.command(ctx, nil, "cp", "-a", "--", source, temp); err != nil {
		return err
	}
	return h.fs.Rename(temp, target)
}

func (h *hostOps) replaceLink(ctx context.Context, source, target string) error {
	if err := h.fs.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	temp, err := h.fs.CreateTemp(filepath.Dir(target), ".homelab-link-")
	if err != nil {
		return err
	}
	defer func() { _ = h.fs.RemoveAll(temp) }()
	if err = h.fs.Remove(temp); err != nil {
		return err
	}
	if _, err = h.command(ctx, nil, "ln", "-s", "--", source, temp); err != nil {
		return err
	}
	return h.fs.Rename(temp, target)
}
