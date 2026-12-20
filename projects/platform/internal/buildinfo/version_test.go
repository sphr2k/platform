package buildinfo

import (
	"bytes"
	"strings"
	"testing"
)

func TestPrintVersion(t *testing.T) {
	var out bytes.Buffer
	for _, args := range [][]string{nil, {"--version", "extra"}, {"--other"}} {
		if PrintVersion(&out, "agent", args) || out.Len() != 0 {
			t.Fatal("unexpected version handling")
		}
	}
	if !PrintVersion(&out, "agent", []string{"--version"}) || len(strings.Fields(out.String())) != 2 || !strings.HasPrefix(out.String(), "agent ") {
		t.Fatalf("invalid version %q", out.String())
	}
}
