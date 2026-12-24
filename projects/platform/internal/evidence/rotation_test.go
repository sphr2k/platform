package evidence

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/tuf"
)

func TestRootReplayRejectsSubstitution(t *testing.T) {
	opts := tuf.DefaultOptions().WithCachePath(t.TempDir())
	if err := prepareRoots(opts, true); err != nil {
		t.Fatal(err)
	}
	r, ok := opts.Fetcher.(*rotations)
	if !ok {
		t.Fatal("missing replay fetcher")
	}
	if _, err := r.DownloadFile("https://example.invalid/timestamp.json", 1024, 0); err == nil {
		t.Fatal("offline refresh succeeded")
	}
	if err := os.MkdirAll(r.dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.dir, r.next()), opts.Root, 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepareRoots(opts, true); err == nil {
		t.Fatal("accepted replayed root at next version")
	}
}
