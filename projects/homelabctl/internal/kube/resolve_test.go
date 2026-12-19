package kube

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolvePathExplicit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ResolvePath(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != path {
		t.Fatalf("got %q want %q", got, path)
	}
}

func TestResolvePathAmbientKUBECONFIG(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", path)
	got, err := ResolvePath("")
	if err != nil {
		t.Fatal(err)
	}
	if got != path {
		t.Fatalf("got %q want %q", got, path)
	}
}

func TestResolvePathMissing(t *testing.T) {
	_, err := ResolvePath(filepath.Join(t.TempDir(), "missing"))
	if err == nil {
		t.Fatal("expected missing kubeconfig error")
	}
}
