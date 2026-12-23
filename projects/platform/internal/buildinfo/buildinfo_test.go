package buildinfo

import (
	"bytes"
	"testing"
)

func TestPrint(t *testing.T) {
	var out bytes.Buffer
	for _, args := range [][]string{nil, {"--version", "extra"}, {"--other"}} {
		if Print(&out, "agent", "v1.2.3", "abc", args) || out.Len() != 0 {
			t.Fatal("unexpected version handling")
		}
	}
	for arg, want := range map[string]string{
		"--version":    "agent v1.2.3\n",
		"--build-info": `{"name":"agent","sourceRevision":"abc","version":"v1.2.3"}` + "\n",
	} {
		out.Reset()
		if !Print(&out, "agent", "v1.2.3", "abc", []string{arg}) || out.String() != want {
			t.Fatalf("%s printed %q", arg, out.String())
		}
	}
}
