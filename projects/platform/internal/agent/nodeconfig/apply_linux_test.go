package nodeconfig

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

type fakeSystemd struct {
	calls  []string
	broken bool
}

func (s *fakeSystemd) Reexecute(context.Context) error {
	s.calls = append(s.calls, "reexecute")
	return nil
}

func (s *fakeSystemd) Reload(context.Context) error {
	s.calls = append(s.calls, "reload")
	return nil
}

func (s *fakeSystemd) Restart(_ context.Context, unit string) error {
	s.calls = append(s.calls, "restart "+unit)
	if s.broken {
		return errors.New("the job ended as failed")
	}
	return nil
}
func (s *fakeSystemd) Active(context.Context, string) (bool, error) { return !s.broken, nil }

type fixture struct {
	t *testing.T
	Host
	systemd *fakeSystemd
}

func newFixture(t *testing.T) fixture {
	dir := t.TempDir()
	systemd := &fakeSystemd{}
	f := fixture{t, Host{
		State: filepath.Join(dir, "state.json"), Run: filepath.Join(dir, "run"),
		Sysctls: filepath.Join(dir, "sys"), Modules: filepath.Join(dir, "module"), Systemd: systemd,
	}, systemd}
	f.LoadModule = func(name string) error {
		if name != "cp210x" {
			return errors.New("not found")
		}
		return os.Mkdir(filepath.Join(f.Modules, name), 0700)
	}
	for _, d := range []string{f.Run, f.Modules, filepath.Join(f.Sysctls, "fs/inotify")} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	f.put(filepath.Join(f.Sysctls, "fs/inotify/max"), "128\n")
	return f
}

func (f fixture) put(path, content string) {
	f.t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		f.t.Fatal(err)
	}
}

func (f fixture) file(name, content, restart string) protocol.NodeConfigFile {
	return protocol.NodeConfigFile{Path: filepath.Join(f.Run, name), Content: content, Restart: restart}
}

// apply expects exactly the given failures, each as a part of path and message.
func (f fixture) apply(files []protocol.NodeConfigFile, want ...string) {
	f.t.Helper()
	req := Request{Allowed: []string{f.Run}, Files: files}
	got, err := f.Apply(f.t.Context(), req)
	if err != nil || len(got) != len(want) {
		f.t.Fatalf("failures %v, want %v: %v", got, want, err)
	}
	for i, failure := range got {
		if !strings.Contains(failure.Path+": "+failure.Message, want[i]) {
			f.t.Fatalf("failure %v, want %q", failure, want[i])
		}
	}
	if f.Settled(req) != (len(want) == 0) {
		f.t.Fatalf("settled with failures %v", want)
	}
}

func (f fixture) sysctl(want string) {
	f.t.Helper()
	if got, err := f.readSysctl("fs/inotify/max"); err != nil || got != want {
		f.t.Fatalf("sysctl is %q, want %q: %v", got, want, err)
	}
}

func TestSysctlLifecycle(t *testing.T) {
	f := newFixture(t)
	f.apply([]protocol.NodeConfigFile{f.file("sysctl.d/a.conf", "# comment\nfs.inotify.max = 1024\n", "")})
	f.sysctl("1024")
	f.apply([]protocol.NodeConfigFile{f.file("sysctl.d/a.conf", "fs.inotify.max=2048", "")})
	f.sysctl("2048")

	// Drift is noticed and corrected.
	f.put(filepath.Join(f.Sysctls, "fs/inotify/max"), "1\n")
	files := []protocol.NodeConfigFile{f.file("sysctl.d/a.conf", "fs.inotify.max=2048", "")}
	if f.Settled(Request{Allowed: []string{f.Run}, Files: files}) {
		t.Fatal("missed drift")
	}
	f.apply(files)
	f.sysctl("2048")

	f.apply(nil)
	f.sysctl("128")
	if _, err := os.Stat(files[0].Path); !os.IsNotExist(err) {
		t.Fatalf("file remains: %v", err)
	}
	f.apply([]protocol.NodeConfigFile{f.file("sysctl.d/a.conf", "fs.typo=1", "")}, "a.conf: unknown sysctl fs/typo")
}

func TestModules(t *testing.T) {
	f := newFixture(t)
	f.apply([]protocol.NodeConfigFile{f.file("modules-load.d/a.conf", "cp210x\n", ""), f.file("modules-load.d/b.conf", "typo\n", "")}, "b.conf: load module typo: not found")
	if !f.loaded("cp210x") {
		t.Fatal("module not loaded")
	}
}

func TestSystemdActions(t *testing.T) {
	f := newFixture(t)
	manager := f.file("systemd/system.conf.d/w.conf", "[Manager]", "")
	dropIn := f.file("systemd/system/x.service.d/a.conf", "[Service]", "x.service")
	expect := func(want ...string) {
		t.Helper()
		if !slices.Equal(f.systemd.calls, want) {
			t.Fatalf("calls %v, want %v", f.systemd.calls, want)
		}
		f.systemd.calls = nil
	}
	f.apply([]protocol.NodeConfigFile{manager})
	expect("reexecute")
	f.apply([]protocol.NodeConfigFile{manager, dropIn})
	expect("reload", "restart x.service")
	f.apply([]protocol.NodeConfigFile{manager, dropIn})
	expect()
	f.apply(nil)
	expect("reexecute", "restart x.service")

	// A failed restart is reported until the unit runs, but not repeated.
	f.systemd.broken = true
	f.apply([]protocol.NodeConfigFile{dropIn}, "a.conf: restart x.service: the job ended as failed")
	f.apply([]protocol.NodeConfigFile{dropIn}, "a.conf: restart x.service: the job ended as failed")
	expect("reload", "restart x.service")
	f.systemd.broken = false
	f.apply([]protocol.NodeConfigFile{dropIn})
	expect()
	f.apply(nil)

	// Another unit replaces a failed one, and a removed file leaves nothing behind.
	f.systemd.broken = true
	f.apply([]protocol.NodeConfigFile{f.file("a", "x", "typo.service")}, "typo.service")
	f.apply([]protocol.NodeConfigFile{f.file("a", "x", "y.service")}, "restart y.service")
	if _, err := f.Apply(t.Context(), Request{Allowed: []string{f.Run}}); err != nil {
		t.Fatal(err)
	}
	f.apply(nil)
}

func TestPathsOutsideAreRejected(t *testing.T) {
	f := newFixture(t)
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(f.Run, "link")); err != nil {
		t.Fatal(err)
	}
	other := protocol.NodeConfigFile{Path: filepath.Join(outside, "a"), Content: "x"}
	dots := protocol.NodeConfigFile{Path: f.Run + "/../b", Content: "x"}
	f.apply([]protocol.NodeConfigFile{f.file("ok", "x", "")})
	for _, bad := range []struct {
		file protocol.NodeConfigFile
		want string
	}{{other, "not below an allowed path"}, {dots, "without . or .."}, {f.file("link/c", "x", ""), "escapes"}} {
		f.apply([]protocol.NodeConfigFile{f.file("ok", "x", ""), bad.file}, bad.want)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("wrote %v", entries)
	}
	if data, err := os.ReadFile(filepath.Join(f.Run, "ok")); err != nil || string(data) != "x" {
		t.Fatalf("%q: %v", data, err)
	}
}

func TestParseSysctls(t *testing.T) {
	got, err := parseSysctls("net.ipv4.conf.eth0/1.rp_filter = 1\nnet/ipv4/conf/eth0.1/rp_filter=2\nnet.ipv4.tcp_rmem = 4096\t1  2\n; x")
	want := []sysctl{{"net/ipv4/conf/eth0.1/rp_filter", "1"}, {"net/ipv4/conf/eth0.1/rp_filter", "2"}, {"net/ipv4/tcp_rmem", "4096 1 2"}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%v: %v", got, err)
	}
}
