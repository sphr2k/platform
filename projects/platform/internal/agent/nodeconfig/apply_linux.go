// Package nodeconfig brings the files of all NodeConfigPolicies into effect on
// this host. Everything it writes and remembers is gone after a reboot.
package nodeconfig

import (
	"cmp"
	"context"
	"encoding/json"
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

// Request is the complete configuration of the host.
type Request struct {
	Allowed []string                  `json:"allowed"`
	Files   []protocol.NodeConfigFile `json:"files"`
}

// Systemd is the part of the service manager that files need.
type Systemd interface {
	// Reexecute also rereads the configuration of systemd itself.
	Reexecute(context.Context) error
	Reload(context.Context) error
	Restart(ctx context.Context, unit string) error
	Active(ctx context.Context, unit string) (bool, error)
}

// Host is where files are applied.
type Host struct {
	State      string // Remembers what to undo.
	Run        string // Parent of the directories with a known reload action.
	Sysctls    string
	Modules    string // Loaded modules.
	LoadModule func(name string) error
	Systemd    Systemd
}

// memory is the content of the state file.
type memory struct {
	// Files maps each written file to the unit to restart when it goes away.
	Files map[string]string `json:"files,omitempty"`
	// Reload holds changed files that systemd has not read yet.
	Reload map[string]bool `json:"reload,omitempty"`
	// Restarts holds units whose restart is due or failed.
	Restarts map[string]restart `json:"restarts,omitempty"`
	// Sysctls holds the values from before the first change.
	Sysctls map[string]before `json:"sysctls,omitempty"`
}

type restart struct {
	Path string `json:"path"`
	// Failure is set before the attempt, so a unit restarts once per change even
	// if the restart ends this process.
	Failure string `json:"failure,omitempty"`
}

type before struct {
	Path  string `json:"path"`
	Value string `json:"value"`
}

func (h Host) load() (memory, error) {
	m := memory{Files: map[string]string{}, Reload: map[string]bool{}, Restarts: map[string]restart{}, Sysctls: map[string]before{}}
	data, err := os.ReadFile(h.State)
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return m, err
	}
	return m, json.Unmarshal(data, &m)
}

func (h Host) save(m memory) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	partial := h.State + ".partial"
	if err := os.WriteFile(partial, data, 0600); err != nil {
		return err
	}
	return os.Rename(partial, h.State)
}

// open returns the allowed directory above path and the rest of path. The
// directory does not follow symbolic links that lead out of it.
func open(allowed []string, path string) (*os.Root, string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, "", errors.New("the path must be absolute and without . or ..")
	}
	for _, dir := range allowed {
		rel, err := filepath.Rel(dir, path)
		if err == nil && rel != "." && filepath.IsLocal(rel) {
			root, err := os.OpenRoot(dir)
			return root, rel, err
		}
	}
	return nil, "", fmt.Errorf("the path is not below an allowed path (%s)", strings.Join(allowed, ", "))
}

func matches(allowed []string, f protocol.NodeConfigFile) (bool, error) {
	root, name, err := open(allowed, f.Path)
	if err != nil {
		return false, err
	}
	defer root.Close()
	data, err := root.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return string(data) == f.Content, err
}

func write(allowed []string, f protocol.NodeConfigFile) error {
	root, name, err := open(allowed, f.Path)
	if err != nil {
		return err
	}
	defer root.Close()
	dir, base := filepath.Split(name)
	if dir = filepath.Clean(dir); dir != "." {
		if err := root.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	partial := filepath.Join(dir, "."+base+".partial")
	if err := root.WriteFile(partial, []byte(f.Content), 0644); err != nil {
		return err
	}
	if err := root.Rename(partial, name); err != nil {
		return errors.Join(err, root.Remove(partial))
	}
	return nil
}

// inDir reports whether path is a .conf file directly in dir below /run.
func (h Host) inDir(path, dir string) bool {
	return filepath.Dir(path) == filepath.Join(h.Run, dir) && filepath.Ext(path) == ".conf"
}

func (h Host) managerConfig(path string) bool { return h.inDir(path, "systemd/system.conf.d") }

func (h Host) unitConfig(path string) bool {
	return strings.HasPrefix(path, filepath.Join(h.Run, "systemd/system")+"/")
}

// Settled reports whether the host already matches the request. It changes
// nothing and works inside the sandbox of the agent.
func (h Host) Settled(req Request) bool {
	m, err := h.load()
	if err != nil || len(m.Files) != len(req.Files) || len(m.Reload)+len(m.Restarts) > 0 {
		return false
	}
	values := map[string]string{}
	for _, f := range req.Files {
		unit, known := m.Files[f.Path]
		if same, err := matches(req.Allowed, f); !known || unit != f.Restart || err != nil || !same {
			return false
		}
		if h.inDir(f.Path, "sysctl.d") {
			settings, err := parseSysctls(f.Content)
			if err != nil {
				return false
			}
			for _, s := range settings {
				values[s.key] = s.value
			}
		}
		if h.inDir(f.Path, "modules-load.d") && slices.ContainsFunc(parseModules(f.Content), func(name string) bool { return !h.loaded(name) }) {
			return false
		}
	}
	for key, want := range values {
		if got, err := h.readSysctl(key); err != nil || got != want {
			return false
		}
	}
	for key := range m.Sysctls {
		if _, wanted := values[key]; !wanted {
			return false
		}
	}
	return true
}

// Apply writes and removes files and runs the actions they need. A failed file
// does not stop the others.
func (h Host) Apply(ctx context.Context, req Request) ([]protocol.NodeConfigFailure, error) {
	m, err := h.load()
	if err != nil {
		return nil, err
	}
	failed := map[string]string{}
	fail := func(path string, err error) {
		if _, known := failed[path]; !known {
			failed[path] = err.Error()
		}
	}
	changed := func(path, unit string) {
		if h.managerConfig(path) || h.unitConfig(path) {
			m.Reload[path] = true
		}
		maps.DeleteFunc(m.Restarts, func(_ string, r restart) bool { return r.Path == path })
		if unit != "" {
			m.Restarts[unit] = restart{Path: path}
		}
	}

	files := slices.SortedFunc(slices.Values(req.Files), func(a, b protocol.NodeConfigFile) int { return cmp.Compare(a.Path, b.Path) })
	var active []protocol.NodeConfigFile
	wanted := map[string]bool{}
	for _, f := range files {
		same, err := matches(req.Allowed, f)
		if err != nil {
			fail(f.Path, err)
			continue
		}
		wanted[f.Path] = true
		unit, known := m.Files[f.Path]
		m.Files[f.Path] = f.Restart
		if !same || !known || unit != f.Restart {
			changed(f.Path, f.Restart)
			// Saved first, so that an interrupted change is completed or undone later.
			if err := h.save(m); err != nil {
				return nil, err
			}
			if err := write(req.Allowed, f); err != nil {
				fail(f.Path, err)
				continue
			}
		}
		active = append(active, f)
	}
	for path, unit := range m.Files {
		if wanted[path] {
			continue
		}
		changed(path, unit)
		if err := h.save(m); err != nil {
			return nil, err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			fail(path, err)
			continue
		}
		delete(m.Files, path)
	}

	if err := h.applySysctls(active, &m, fail); err != nil {
		return nil, err
	}
	for _, f := range active {
		if !h.inDir(f.Path, "modules-load.d") {
			continue
		}
		for _, name := range parseModules(f.Content) {
			if h.loaded(name) {
				continue
			}
			if err := h.LoadModule(name); err != nil {
				fail(f.Path, fmt.Errorf("load module %s: %w", name, err))
			}
		}
	}
	h.reload(ctx, &m, fail)
	if err := h.restart(ctx, &m, fail); err != nil {
		return nil, err
	}
	if err := h.save(m); err != nil {
		return nil, err
	}
	failures := []protocol.NodeConfigFailure{}
	for _, path := range slices.Sorted(maps.Keys(failed)) {
		failures = append(failures, protocol.NodeConfigFailure{Path: path, Message: failed[path]})
	}
	return failures, nil
}

func (h Host) reload(ctx context.Context, m *memory, fail func(string, error)) {
	if len(m.Reload) == 0 {
		return
	}
	action := h.Systemd.Reload
	for path := range m.Reload {
		if h.managerConfig(path) {
			action = h.Systemd.Reexecute
		}
	}
	if err := action(ctx); err != nil {
		for path := range m.Reload {
			fail(path, fmt.Errorf("reload systemd: %w", err))
		}
		return
	}
	clear(m.Reload)
}

func (h Host) restart(ctx context.Context, m *memory, fail func(string, error)) error {
	if len(m.Reload) > 0 {
		return nil // The units would start with their old configuration.
	}
	for _, unit := range slices.Sorted(maps.Keys(m.Restarts)) {
		r := m.Restarts[unit]
		if r.Failure == "" {
			r.Failure = fmt.Sprintf("the restart of %s did not finish", unit)
			m.Restarts[unit] = r
			if err := h.save(*m); err != nil {
				return err
			}
			err := h.Systemd.Restart(ctx, unit)
			if err == nil {
				delete(m.Restarts, unit)
				continue
			}
			r.Failure = fmt.Sprintf("restart %s: %v", unit, err)
			m.Restarts[unit] = r
		} else if active, err := h.Systemd.Active(ctx, unit); err == nil && active {
			delete(m.Restarts, unit) // Someone repaired it.
			continue
		}
		fail(r.Path, errors.New(r.Failure))
		if _, exists := m.Files[r.Path]; !exists {
			delete(m.Restarts, unit) // The file is gone, so nobody can correct it.
		}
	}
	return nil
}
