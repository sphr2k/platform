package host

import (
	"encoding/json"
	"testing"

	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
)

func TestCompileSeed(t *testing.T) {
	const source = "apiVersion: platform.sphr2k.io/v1alpha1\nkind: ImageGuardPolicy\nmetadata: {name: default}\nspec:\n  mode: enforce\n  templates: {}\n  signers: {}\n"
	spec, err := parsePolicy([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	b, err := compileSeed(spec)
	if err != nil {
		t.Fatal(err)
	}
	var s imageguard.Snapshot
	if json.Unmarshal(b, &s) != nil || s.Spec.Mode != "enforce" || s.Validate() != nil {
		t.Fatal("invalid seed")
	}
	for _, extra := range []string{"---\n" + source, "  unknown: true\n", "  mode: audit\n"} {
		if _, err := parsePolicy([]byte(source + extra)); err == nil {
			t.Fatal("accepted ambiguous seed")
		}
	}
}
