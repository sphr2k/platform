package worker

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"testing"
	"testing/fstest"

	rig "github.com/k0sproject/rig/v2"
	"github.com/k0sproject/rig/v2/cmd"
	rigos "github.com/k0sproject/rig/v2/os"
	"github.com/k0sproject/rig/v2/remotefs"
	"github.com/k0sproject/rig/v2/rigtest"
)

const (
	crioTestTarget = "1.37.2"
	crioTestOld    = "1.36.3"
	crioTestDryRun = "dry-run"
)

func TestCRIOPackagesSelectManagerAndPreserveNewer(t *testing.T) {
	files := fstest.MapFS{"node-config/crio.toml": {Data: []byte(`[apt]
version = "1.37.2"
package_version = "1.37.2-1.1"
repository = "files/crio/apt.list"
key = "files/crio/apt.asc"
[dnf]
version = "1.37.2"
package_version = "1.37.2-150500.1.1"
repository = "files/crio/crio.repo"
key = "files/crio/rpm.asc"
`)}}
	for _, manager := range []string{crioAPT, crioDNF} {
		d, err := readCRIOPackage(files, manager)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			installed string
			needed    bool
		}{{"", true}, {"1.36.3-48.oracle", true}, {crioTestTarget, false}, {"1.37.3-oracle", false}, {"1.38.0", false}} {
			got, err := d.needsInstall(tc.installed)
			if err != nil || got != tc.needed {
				t.Fatalf("%s installed=%s: install=%v error=%v", manager, tc.installed, got, err)
			}
		}
		if _, err := d.needsInstall("not-a-version"); err == nil {
			t.Fatal("unknown installed version accepted")
		}
	}
	if _, err := readCRIOPackage(files, "yum"); err == nil {
		t.Fatal("unsupported manager accepted")
	}
}

// crioTestFS records the file effects of Rig's atomic writer without touching the host.
type crioTestFS struct {
	remotefs.FS
	files  map[string][]byte
	writes int
}

func (f *crioTestFS) ReadFile(p string) ([]byte, error) {
	if b, ok := f.files[p]; ok {
		return b, nil
	}
	return nil, fmt.Errorf("cat: no such file")
}
func (f *crioTestFS) Stat(p string) (fs.FileInfo, error) {
	if p == "/usr/bin/crio" {
		return fs.Stat(fstest.MapFS{componentCRIO: {Mode: 0755}}, componentCRIO)
	}
	if _, ok := f.files[p]; ok {
		return fs.Stat(fstest.MapFS{"file": {Mode: 0755}}, "file")
	}
	return nil, fs.ErrNotExist
}
func (f *crioTestFS) Dir(p string) string                { return path.Dir(p) }
func (f *crioTestFS) MkdirAll(string, fs.FileMode) error { return nil }
func (f *crioTestFS) CreateTemp(dir, prefix string) (string, error) {
	return dir + "/" + prefix + "test", nil
}
func (f *crioTestFS) WriteFile(p string, b []byte, _ fs.FileMode) error {
	f.writes++
	f.files[p] = b
	return nil
}
func (f *crioTestFS) Chmod(string, fs.FileMode) error { return nil }
func (f *crioTestFS) Rename(a, b string) error {
	f.files[b] = f.files[a]
	delete(f.files, a)
	return nil
}
func (f *crioTestFS) Remove(p string) error    { delete(f.files, p); return nil }
func (f *crioTestFS) RemoveAll(p string) error { return f.Remove(p) }

func TestCRIOUsesRigPackageManagersWithoutDowngradeOrDryRunWrites(t *testing.T) {
	for _, tc := range []struct{ os, manager string }{{"ubuntu", crioAPT}, {"ol", crioDNF}} {
		for _, mode := range []string{crioTestDryRun, "upgrade", "newer"} {
			t.Run(tc.manager+"/"+mode, func(t *testing.T) {
				installed := crioTestOld
				if mode == "newer" {
					installed = "1.38.1"
				}
				mock := rigtest.NewMockRunner()
				mock.AddCommand(func(string) bool { return true }, func(a *rigtest.A) error {
					if strings.Contains(a.Command, "/usr/bin/crio") {
						_, e := io.WriteString(a.Stdout, "crio version "+installed)
						return e
					}
					if strings.Contains(a.Command, "install -y") {
						installed = crioTestTarget
					}
					return nil
				})
				filesystem := &crioTestFS{files: map[string][]byte{}}
				release := "24.04"
				if tc.os == "ol" {
					release = "9.8"
				}
				client, err := rig.NewClient(rig.WithConnection(mock.MockConnection), rig.WithRunner(mock), rig.WithOSReleaseProvider(func(cmd.SimpleRunner) (*rigos.Release, error) {
					return &rigos.Release{ID: tc.os, Version: release}, nil
				}), rig.WithRemoteFSProvider(func(cmd.Runner) (remotefs.FS, error) { return filesystem, nil }))
				if err != nil {
					t.Fatal(err)
				}
				files := fstest.MapFS{"node-config/crio.toml": {Data: []byte("[" + tc.manager + "]\nversion = \"1.37.2\"\npackage_version = \"1.37.2-1.1\"\nrepository = \"files/repo\"\nkey = \"files/key\"\n")}, "node-config/files/repo": {Data: []byte("signed repository")}, "node-config/files/key": {Data: []byte("signing key")}}
				runner := Runner{Files: files}
				_, err = runner.reconcileCRIO(context.Background(), client, mode != crioTestDryRun, false)
				if err != nil {
					t.Fatal(err)
				}
				commands := strings.Join(mock.Commands(), "\n")
				if mode == "upgrade" {
					if !strings.Contains(commands, tc.manager+map[string]string{crioAPT: "-get", crioDNF: ""}[tc.manager]+" install -y") {
						t.Fatalf("Rig package installation missing: %s", commands)
					}
					if _, ok := filesystem.files["/usr/sbin/policy-rc.d"]; ok {
						t.Fatal("service suppression leaked")
					}
				} else if strings.Contains(commands, "install -y") {
					t.Fatalf("unexpected package installation: %s", commands)
				}
				if mode == crioTestDryRun && filesystem.writes != 0 {
					t.Fatal("dry-run wrote files")
				}
			})
		}
	}
}

func TestNewerCRIOIsAlsoRetainedDuringOtherNodeChanges(t *testing.T) {
	wanted := map[string]string{componentCRIO: crioTestTarget, crioAPTPackage: "1.37.2-1.1", componentKubelet: controlPlaneVersion}
	before := Inspection{Versions: map[string]string{componentCRIO: "1.38.1", crioAPTPackage: "1.38.1-oracle", componentKubelet: controlPlaneVersion}, Files: []string{"/var/lib/kubelet/config.yaml"}}
	retainNewerCRIO(before, wanted)
	for _, component := range activationComponents(before, wanted, false) {
		if component == componentCRIO {
			t.Fatal("unrelated node change restarts newer CRI-O")
		}
	}
}
