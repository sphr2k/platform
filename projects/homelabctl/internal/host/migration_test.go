package host

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestMigrationIsolation(t *testing.T) {
	target := Node{Address: "10.1.1.2", Role: "agent", Model: "generic", Architecture: "amd64"}
	for _, address := range []string{"", "8.8.8.8", "host;exit"} {
		if _, _, err := migrationSource(target, address, "legacy", Settings{}); err == nil {
			t.Fatal(address)
		}
	}
	src, settings, err := migrationSource(target, "10.1.1.3", "legacy", Settings{Port: 22})
	if err != nil || src.Address != "10.1.1.3" || settings.User != "legacy" || settings.Port != 22 {
		t.Fatal(err)
	}
	same, legacy, err := migrationSource(target, target.Address, "legacy", Settings{User: "new", Port: 22})
	if err != nil || same.Address != target.Address || same.Role != "" || legacy.User != "legacy" {
		t.Fatal("in-place audit must use an isolated source")
	}
	target.Role = "server"
	if _, _, err := migrationSource(target, src.Address, "legacy", settings); err == nil {
		t.Fatal("server accepted")
	}
	if !strings.Contains(preflight("worker", target), "test ! -e /var/lib/incus") {
		t.Fatal("bootstrap guard missing")
	}
	var out bytes.Buffer
	failed := errors.New("source unreachable")
	err = auditMigration(func(cmd string, b []byte) (string, error) {
		if cmd != "/bin/sh -eu -s" || string(b) != auditScript {
			t.Fatal("unexpected operation")
		}
		return "partial", failed
	}, &out)
	if !errors.Is(err, failed) || out.Len() != 0 {
		t.Fatal("partial audit accepted")
	}
}
