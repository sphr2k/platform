package spot

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"strings"
	"testing"

	"github.com/k0sproject/rig/v2/remotefs"
)

type seedFile struct {
	content []byte
	mode    fs.FileMode
}
type seedFS struct {
	remotefs.FS
	files       map[string]seedFile
	renameCount int
	failTarget  string
}

func newSeedFS() *seedFS                           { return &seedFS{files: map[string]seedFile{}} }
func (*seedFS) Dir(name string) string             { return path.Dir(name) }
func (*seedFS) MkdirAll(string, fs.FileMode) error { return nil }
func (f *seedFS) CreateTemp(dir, prefix string) (string, error) {
	return path.Join(dir, prefix+"test"), nil
}
func (f *seedFS) WriteFile(name string, data []byte, mode fs.FileMode) error {
	if !strings.Contains(path.Base(name), ".tmp-") {
		return errors.New("non-atomic direct write")
	}
	f.files[name] = seedFile{content: bytes.Clone(data), mode: mode}
	return nil
}
func (f *seedFS) Chmod(name string, mode fs.FileMode) error {
	current, ok := f.files[name]
	if !ok {
		return fs.ErrNotExist
	}
	current.mode = mode
	f.files[name] = current
	return nil
}
func (f *seedFS) Rename(from, to string) error {
	if to == f.failTarget {
		return errors.New("replace failed")
	}
	file, ok := f.files[from]
	if !ok {
		return fs.ErrNotExist
	}
	f.files[to] = file
	delete(f.files, from)
	f.renameCount++
	return nil
}
func (f *seedFS) RemoveAll(name string) error { delete(f.files, name); return nil }

func TestNoCloudAtomicUploadIntegrityPermissions(t *testing.T) {
	remote := newSeedFS()
	content := []byte("#cloud-config\nusers:\n  - name: test\n\x00binary tail\n")
	if err := uploadNoCloudSeed(remote, content); err != nil {
		t.Fatal(err)
	}
	if remote.renameCount != 3 {
		t.Fatalf("atomic renames: %d", remote.renameCount)
	}
	for _, tc := range []struct {
		name, contents string
		mode           fs.FileMode
	}{
		{"/var/lib/cloud/seed/nocloud/user-data", string(content), 0600},
		{"/var/lib/cloud/seed/nocloud/meta-data", "instance-id: iid-homelab\n", 0644},
		{"/etc/cloud/cloud.cfg.d/99-homelab-seed.cfg", "datasource_list: [ NoCloud, None ]\n", 0644},
	} {
		file, ok := remote.files[tc.name]
		if !ok || file.mode != tc.mode || string(file.content) != tc.contents {
			t.Fatalf("%s = %+v (exists=%v)", tc.name, file, ok)
		}
	}
	for name := range remote.files {
		if strings.Contains(name, ".tmp-") {
			t.Fatalf("orphan temporary file %s", name)
		}
	}
}

func TestNoCloudAtomicUploadFailurePreservesPreviousFile(t *testing.T) {
	remote := newSeedFS()
	const dest = "/var/lib/cloud/seed/nocloud/user-data"
	remote.files[dest] = seedFile{content: []byte("previous"), mode: 0600}
	remote.failTarget = dest
	if err := uploadNoCloudSeed(remote, []byte("replacement")); err == nil {
		t.Fatal("expected rename failure")
	}
	if got := string(remote.files[dest].content); got != "previous" {
		t.Fatalf("non-atomic mutation: %q", got)
	}
	for name := range remote.files {
		if strings.Contains(name, ".tmp-") {
			t.Fatalf("temp not cleaned %s", name)
		}
	}
}
