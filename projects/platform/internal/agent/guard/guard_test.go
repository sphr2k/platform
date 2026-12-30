package guard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/platform/internal/agent/identity"
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
)

const (
	container = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digest    = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// images stands in for the runtime. Every name but missing exists.
type images string

func (i images) Resolve(context.Context, string) (identity.Image, error) {
	if i == "missing" {
		return identity.Image{}, errors.New("no such image")
	}
	return identity.Image{Repository: string(i), Digest: digest}, nil
}

func TestHookState(t *testing.T) {
	valid := `{"id":"` + container + `","status":"creating"}`
	for _, state := range []string{valid, strings.Replace(valid, "creating", "created", 1)} {
		if got, err := hookID(strings.NewReader(state)); err != nil || got != container {
			t.Fatal(got, err)
		}
	}
	for _, bad := range []string{"", strings.Replace(valid, container, "../bad", 1), strings.Replace(valid, "creating", "running", 1)} {
		if _, err := hookID(strings.NewReader(bad)); err == nil {
			t.Fatal("invalid OCI state accepted")
		}
	}
}

func TestHookDecision(t *testing.T) {
	for _, c := range []struct {
		mode, image string
		starts      bool
	}{
		{"enforce", "ghcr.io/org/allowed", true},
		{"enforce", "ghcr.io/org/other", false},
		{"enforce", "missing", false},
		{"audit", "ghcr.io/org/other", true},
		{"", "ghcr.io/org/allowed", false},
	} {
		g := Guard{Dir: t.TempDir(), Failure: filepath.Join(t.TempDir(), "failure"), Resolver: images(c.image)}
		if c.mode != "" {
			snapshot, err := imageguard.New(imageguard.Spec{Mode: c.mode, Unsigned: []string{"ghcr.io/org/allowed"}}, 1)
			if err != nil {
				t.Fatal(err)
			}
			if err = snapshot.Store(g.PolicyPath()); err != nil {
				t.Fatal(err)
			}
		}
		err := g.Hook(strings.NewReader(`{"id":"` + container + `","status":"created"}`))
		if (err == nil) != c.starts {
			t.Errorf("%+v: %v", c, err)
		}
		_, err = os.Stat(g.Failure)
		if (err != nil) != (c.image == "ghcr.io/org/allowed" && c.mode != "") {
			t.Errorf("%+v: failure file: %v", c, err)
		}
	}
}

func TestReason(t *testing.T) {
	got := reason(errors.Join(errors.New(`Get "https://cdn.example/blob?sig=secret&se=1": timeout`), errors.New("second")))
	if got != `Get "https://cdn.example/blob": timeout second` {
		t.Fatal(got)
	}
}
