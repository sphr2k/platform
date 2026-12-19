package app

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/homelabctl/internal/bootstrap"
	"github.com/sphr2k/platform/projects/homelabctl/internal/cli"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
)

func TestComposeResolvesAmbientKubeconfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte("apiVersion: v1\nkind: Config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", path)
	got, err := kube.ResolvePath("")
	if err != nil {
		t.Fatal(err)
	}
	if got != path {
		t.Fatalf("got %q", got)
	}
	_, err = Compose(context.Background(), cli.Options{Kind: cli.KindNodeStatus, Kubeconfig: ""}, config.Node{}, &bootstrap.Config{}, io.Discard)
	if err == nil {
		t.Fatal("expected later compose failure, not success")
	}
	if strings.Contains(err.Error(), "--kubeconfig is required") {
		t.Fatalf("empty kubeconfig must be ambient, got %v", err)
	}
}
