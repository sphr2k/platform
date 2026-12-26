package nodeconfig

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

type sysctl struct{ key, value string }

// lines returns the lines of a systemd configuration file without comments.
func lines(content string) []string {
	var result []string
	for line := range strings.Lines(content) {
		if line = strings.TrimSpace(line); line != "" && line[0] != '#' && line[0] != ';' {
			result = append(result, line)
		}
	}
	return result
}

func parseModules(content string) []string { return lines(content) }

// parseSysctls reads the format of sysctl.d without glob patterns. Keys are
// returned as paths below /proc/sys.
func parseSysctls(content string) ([]sysctl, error) {
	var result []sysctl
	for _, line := range lines(content) {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%q is not a key = value line", line)
		}
		key = strings.TrimSpace(key)
		// The first separator decides, as in sysctl.d(5): a.b/c names a/b.c.
		if i := strings.IndexAny(key, "./"); i >= 0 && key[i] == '.' {
			key = strings.NewReplacer(".", "/", "/", ".").Replace(key)
		}
		result = append(result, sysctl{key, normalize(value)})
	}
	return result, nil
}

// normalize makes values comparable. The kernel separates numbers with tabs.
func normalize(value string) string { return strings.Join(strings.Fields(value), " ") }

func (h Host) readSysctl(key string) (string, error) {
	root, err := os.OpenRoot(h.Sysctls)
	if err != nil {
		return "", err
	}
	defer root.Close()
	data, err := root.ReadFile(key)
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("unknown sysctl %s", key)
	}
	return normalize(string(data)), err
}

func (h Host) writeSysctl(key, value string) error {
	root, err := os.OpenRoot(h.Sysctls)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.OpenFile(key, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(value + "\n")
	return errors.Join(err, f.Close())
}

// applySysctls sets the values of all files, of which later ones win, and
// restores the values that no file sets anymore.
func (h Host) applySysctls(files []protocol.NodeConfigFile, m *memory, fail func(string, error)) error {
	type setting struct{ path, value string }
	wanted := map[string]setting{}
	for _, f := range files {
		if !h.inDir(f.Path, "sysctl.d") {
			continue
		}
		settings, err := parseSysctls(f.Content)
		if err != nil {
			fail(f.Path, err)
			continue
		}
		for _, s := range settings {
			wanted[s.key] = setting{f.Path, s.value}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(wanted)) {
		want := wanted[key]
		current, err := h.readSysctl(key)
		if err != nil {
			fail(want.path, err)
			continue
		}
		if _, known := m.Sysctls[key]; !known {
			m.Sysctls[key] = before{Path: want.path, Value: current}
			if err := h.save(*m); err != nil {
				return err
			}
		}
		if current == want.value {
			continue
		}
		if err := h.writeSysctl(key, want.value); err != nil {
			fail(want.path, fmt.Errorf("set sysctl %s: %w", key, err))
		}
	}
	for key, old := range m.Sysctls {
		if _, ok := wanted[key]; ok {
			continue
		}
		if err := h.writeSysctl(key, old.Value); err != nil {
			fail(old.Path, fmt.Errorf("restore sysctl %s: %w", key, err))
			continue
		}
		delete(m.Sysctls, key)
	}
	return nil
}

func (h Host) loaded(name string) bool {
	_, err := os.Stat(filepath.Join(h.Modules, strings.ReplaceAll(name, "-", "_")))
	return err == nil
}
