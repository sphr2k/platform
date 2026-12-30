package v1alpha1

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// The test runs the same program as `mise run generate`. The Go packages of controller-tools have the generators too, but
// they write the version of the main module into the CRDs. Here that is this module, so the files would always differ.
func TestGeneratedFilesAreCurrent(t *testing.T) {
	directory := t.TempDir()
	if output, err := exec.CommandContext(t.Context(), "controller-gen", "object", "crd", "paths=.", "output:dir="+directory).CombinedOutput(); err != nil {
		t.Fatalf("controller-gen: %v\n%s", err, output)
	}
	want := read(t, filepath.Join(directory, "*"))
	got := read(t, "zz_generated.*")
	maps.Copy(got, read(t, filepath.FromSlash("../../config/crd/*.yaml")))
	if len(want) == 0 {
		t.Fatal("controller-gen wrote nothing")
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		if content, found := got[name]; !found {
			t.Errorf("%s is missing, run `mise run generate`", name)
		} else if content != want[name] {
			t.Errorf("%s is stale, run `mise run generate`", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(got)) {
		if _, found := want[name]; !found {
			t.Errorf("%s is left over, remove it", name)
		}
	}
}

// read returns the content of the matching files by name.
func read(t *testing.T, pattern string) map[string]string {
	t.Helper()
	paths, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, path := range paths {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		files[filepath.Base(path)] = string(content)
	}
	return files
}
