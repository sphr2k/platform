package host

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEdgeToolStaging(t *testing.T) {
	dir := t.TempDir()
	pins := map[string]string{}
	for _, name := range []string{"gh", "oras", "platformctl"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
		pins[name] = fmt.Sprintf("%x", sha256.Sum256([]byte(name)))
	}
	var calls []string
	var data []byte
	run := func(command string, b []byte) (string, error) {
		calls = append(calls, command)
		if strings.HasPrefix(command, "sha256sum ") {
			return fmt.Sprintf("%x  %s", sha256.Sum256(data), strings.TrimPrefix(command, "sha256sum ")), nil
		}
		data = b
		return "", nil
	}
	if err := installEdgeTools(run, dir, ""); err == nil || len(calls) != 0 {
		t.Fatal("missing pin must block staging")
	}
	if err := stageEdgeTools(run, dir, pins); err != nil {
		t.Fatal(err)
	}
	if calls[len(calls)-1] != "systemctl daemon-reload" {
		t.Fatal(calls)
	}
	for _, cmd := range calls {
		if strings.HasPrefix(cmd, "systemctl ") && cmd != "systemctl daemon-reload" && cmd != "systemctl is-enabled --quiet kairos-upgrade.timer" {
			t.Fatal(cmd)
		}
	}
	calls = nil
	pins["platformctl"] = pins["gh"]
	if err := stageEdgeTools(run, dir, pins); err == nil || len(calls) != 0 {
		t.Fatal("invalid CLI must block all writes")
	}
}
