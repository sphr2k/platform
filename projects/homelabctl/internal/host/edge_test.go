package host

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/homelabctl/internal/inventory"
	"github.com/sphr2k/platform/projects/homelabctl/internal/secretref"
)

func TestEdgeConvergence(t *testing.T) {
	var i Inventory
	i.Cluster = &inventory.Cluster{}
	i.Platform = &inventory.Platform{}
	i.Platform.Updates.Enabled = true
	i.Edge = &Edge{Name: "edge", Model: "generic", Architecture: "amd64"}
	i.Gateway.Address = "10.0.0.2"
	i.Secrets.Providers = secretref.Providers{"test": {Type: "doppler", Project: "example", Config: "test"}}
	i.Edge.Key.Ref = secretref.Ref{Provider: "test", Key: "TOKEN"}
	root := t.TempDir()
	write := func(name, value string) {
		path := filepath.Join(root, "infrastructure", name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("00-oci-ingress/ingress.nft", "address: WORKER_IP\n")
	for _, name := range []string{"70-edge", "80-network", "90-ingress"} {
		write("hosts/edge/oem/"+name+".yaml", "#cloud-config\n# {{ edge.update }}\n")
	}
	files, rules, err := i.edgeFiles(root, "/usr/sbin/nft")
	if err != nil || len(files) != 3 || !strings.Contains(string(files[0].data), `"enabled":false`) {
		t.Fatal("unapproved updater enabled or missing stages", err)
	}
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	lookups := 0
	get := func(context.Context, secretref.Provider, string) ([]byte, error) { lookups++; return []byte(key), nil }
	run := func(command string, stdin []byte) (string, error) {
		if strings.Contains(command, key) || strings.Contains(command, "restart") || strings.Contains(command, "run-stage") {
			t.Fatal("unexpected mutation or key on command line")
		}
		switch {
		case strings.Contains(command, "command -v"):
			return "/usr/sbin/nft", nil
		case strings.Contains(command, "sha256sum /etc/edge-ingress.nft"):
			return fmt.Sprintf("%x  /etc/edge-ingress.nft", sha256.Sum256(rules)), nil
		case strings.Contains(command, "echo present"):
			return "present", nil
		case strings.Contains(command, "--check -f -"):
			if string(stdin) != "address: 10.0.0.2\n" {
				t.Fatal("expected rendered worker address")
			}
			return "", nil
		case strings.Contains(command, "systemctl disable --now edge-envoy.service"), strings.Contains(command, "systemctl is-active"):
			return "", nil
		case strings.HasPrefix(command, "cmp "):
			if string(stdin) != key+"\n" {
				t.Fatal("missing comparison")
			}
			return "", nil
		}
		for _, f := range files {
			if strings.Contains(command, "/oem/"+f.name) {
				return fmt.Sprintf("%x  /oem/%s", sha256.Sum256(f.data), f.name), nil
			}
		}
		t.Fatal("unexpected command", command)
		return "", nil
	}
	for _, apply := range []bool{false, true, true} {
		if err = i.reconcileEdge(t.Context(), root, apply, run, get, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	if lookups != 2 {
		t.Fatal("plan resolved secret")
	}
}
