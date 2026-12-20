package imageguard

import (
	"strings"
	"testing"

	api "github.com/sphr2k/platform/projects/platform/api/v1alpha1"
)

func TestCompile(t *testing.T) {
	s := api.ImageGuardPolicySpec{Mode: "audit", Templates: map[string]api.TrustTemplate{"github": {Issuer: "https://token.actions.githubusercontent.com", TransparencyLog: "required", CertificateTransparency: "required"}}, Signers: map[string]api.Signer{"release": {Extends: "github", Repository: "org/project", Workflow: "release.yml", Ref: "refs/heads/main", Images: []string{"ghcr.io/org/*"}}}}
	p, err := Compile(s)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := p.Lookup("ghcr.io/org/service")
	if !ok || r.Identity != "https://github.com/org/project/.github/workflows/release.yml@refs/heads/main" {
		t.Fatal(r)
	}
	if _, ok := p.Lookup("ghcr.io/organization/service"); ok {
		t.Fatal("namespace boundary")
	}
	s.Signers["other"] = api.Signer{Extends: "github", Identity: "other", Images: []string{"ghcr.io/org/service"}}
	if _, err := Compile(s); err == nil {
		t.Fatal("overlap")
	}
	delete(s.Signers, "other")
	for _, image := range []string{"ghcr.io/org/service@sha256:" + strings.Repeat("a", 64), "ghcr.io/other/service:latest", "ghcr.io/other/service@sha256:abc"} {
		s.Unsigned = []api.PinnedImage{api.PinnedImage(image)}
		if _, err := Compile(s); err == nil {
			t.Fatal(image)
		}
	}
	s.Unsigned = []api.PinnedImage{api.PinnedImage("ghcr.io/other/service@sha256:" + strings.Repeat("a", 64))}
	if _, err := Compile(s); err != nil {
		t.Fatal(err)
	}
}
