package guard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/platform/internal/agent/identity"
)

const (
	container = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digest    = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	policy    = `{"mode":"MODE","templates":{},"signers":{},"unsigned":["ghcr.io/org/allowed"]}`
)

// images stands in for the runtime and for Podman. Every name but missing exists.
type images string

func (i images) Resolve(ctx context.Context, _ string) (identity.Image, error) {
	return i.Pull(ctx, string(i))
}

func (images) Pull(_ context.Context, name string) (identity.Image, error) {
	if name == "missing" {
		return identity.Image{}, errors.New("no such image")
	}
	return identity.Image{Repository: name, Digest: digest}, nil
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
			if _, err := g.Apply(strings.NewReader(strings.Replace(policy, "MODE", c.mode, 1))); err != nil {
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

func TestApplyKeepsPolicyOnError(t *testing.T) {
	g := Guard{Dir: filepath.Join(t.TempDir(), "new")}
	valid := strings.Replace(policy, "MODE", "enforce", 1)
	active, err := g.Apply(strings.NewReader(valid))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "{}", valid + valid, policy, strings.Replace(valid, "unsigned", "unknown", 1)} {
		if _, err := g.Apply(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
		if got, err := g.Policy(); err != nil || got.Revision != active.Revision {
			t.Fatal(got, err)
		}
	}
}

func TestCheckQuadlets(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	g := Guard{Dir: t.TempDir()}
	check := func() (string, error) {
		var out strings.Builder
		err := g.CheckQuadlets(t.Context(), images(""), dir, &out)
		return out.String(), err
	}
	write("containers/systemd/app.container", "[Container]\nImage=shared.image\nEnvironment=TOKEN=secret\n")
	write("containers/systemd/shared.image", "[Image]\nImage=ghcr.io/org/allowed\n")
	write("systemd/system/other.service", "[Container]\nImage=ghcr.io/org/other\n")
	if _, err := check(); err == nil {
		t.Fatal("checked without a policy")
	}
	apply := func(mode string) {
		t.Helper()
		if _, err := g.Apply(strings.NewReader(strings.Replace(policy, "MODE", mode, 1))); err != nil {
			t.Fatal(err)
		}
	}
	apply("enforce")
	if out, err := check(); err != nil || out != "" {
		t.Fatal(out, err)
	}
	write("containers/systemd/shared.image", "[Image]\nImage=ghcr.io/org/other\n")
	const rejected = "containers/systemd/shared.image: ghcr.io/org/other: no matching rule\n"
	if out, err := check(); err == nil || out != rejected {
		t.Fatal(out, err)
	}
	apply("audit")
	if out, err := check(); err != nil || out != rejected {
		t.Fatal(out, err)
	}
	for image, want := range map[string]string{"": "no Image=", "missing": "no such image", "gone.image": "missing", "app.build": "built on the host"} {
		write("app.container", "[Container]\nImage="+image+"\n")
		if out, err := check(); err == nil || !strings.Contains(out, want) {
			t.Fatal(image, out, err)
		}
	}
}

func TestImageKey(t *testing.T) {
	const text = "[Unit]\nImage=unit\n[Container]\n# Image=comment \\\nImage=first\nExec=run \\\n# note\nImage=argument\n Image = last \n[Service]\nImage=service\n"
	if got := imageKey(text, "Container"); got != "last" {
		t.Fatal(got)
	}
	if got := imageKey(strings.Replace(text, " Image = last \n", "", 1), "Container"); got != "first" {
		t.Fatal(got)
	}
}

func TestReason(t *testing.T) {
	got := reason(errors.Join(errors.New(`Get "https://cdn.example/blob?sig=secret&se=1": timeout`), errors.New("second")))
	if got != `Get "https://cdn.example/blob": timeout second` {
		t.Fatal(got)
	}
}
