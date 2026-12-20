package host

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyMedia(t *testing.T) {
	dir := t.TempDir()
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	node := Node{Model: "rpi4", Image: "expected"}
	write("OCI_IMAGE", node.Image+"\n")
	write("disk.raw", "medium")
	write("SHA256SUMS", fmt.Sprintf("%x *disk.raw\n", sha256.Sum256([]byte("medium"))))
	if err := verifyMedia(dir, node); err != nil {
		t.Fatal(err)
	}
	if verifyMedia(dir, Node{Model: "generic", Image: "expected"}) == nil {
		t.Fatal("accepted wrong model")
	}
	write("disk.raw", "modified")
	if verifyMedia(dir, node) == nil {
		t.Fatal("accepted modified medium")
	}
	write("disk.raw", "medium")
	write("OCI_IMAGE", "other")
	if verifyMedia(dir, node) == nil {
		t.Fatal("accepted wrong source")
	}
}
