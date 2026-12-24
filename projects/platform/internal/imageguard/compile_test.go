package imageguard

import (
	"strings"
	"testing"
)

func TestCompile(t *testing.T) {
	s := Spec{Mode: "audit", Templates: map[string]Template{"github": {Issuer: "https://token.actions.githubusercontent.com", TransparencyLog: "required", CertificateTransparency: "required"}}, Signers: map[string]Signer{"release": {Extends: "github", Repository: "org/project", Workflow: "release.yml", Ref: "refs/heads/main", Images: []string{"ghcr.io/org/*"}}}}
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
	s.Signers["other"] = Signer{Extends: "github", Identity: "other", Images: []string{"ghcr.io/org/service"}}
	if _, err := Compile(s); err == nil {
		t.Fatal("overlap")
	}
	delete(s.Signers, "other")
	for _, image := range []string{"ghcr.io/org/service", "ghcr.io/other/*", "ghcr.io/org/service@sha256:" + strings.Repeat("a", 64), "ghcr.io/other/service:latest", "ghcr.io/other/service@sha256:abc"} {
		s.Unsigned = []string{image}
		if _, err := Compile(s); err == nil {
			t.Fatal(image)
		}
	}
	s.Unsigned = []string{"ghcr.io/other/service@sha256:" + strings.Repeat("a", 64)}
	if _, err := Compile(s); err != nil {
		t.Fatal(err)
	}
}

func TestGitHubSourceConstraints(t *testing.T) {
	template := Template{Issuer: "https://token.actions.githubusercontent.com", TrustRoot: "github", PredicateType: "https://slsa.dev/provenance/v1", TransparencyLog: "disabled", CertificateTransparency: "disabled", SourceRepository: "org/source", SourceRef: "refs/heads/main"}
	if !validTrust(template) {
		t.Fatal("valid signed timestamp policy rejected")
	}
	template.PredicateType = "https://example.org/test-result/v1"
	if !validTrust(template) {
		t.Fatal("other signed statement rejected")
	}
	template.PredicateType = ""
	if validTrust(template) {
		t.Fatal("accepted unspecified statement")
	}
	template.PredicateType = "https://slsa.dev/provenance/v1"
	template.SourceRepository = ""
	if validTrust(template) {
		t.Fatal("accepted shared workflow without caller constraint")
	}
	template.SourceRepository = "org/source"
	template.TrustRoot = "sigstore"
	if validTrust(template) {
		t.Fatal("ignored caller constraint")
	}
}

func TestRepositoryException(t *testing.T) {
	p, err := Compile(Spec{Mode: "enforce", Unsigned: []string{"ghcr.io/org/service"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, digit := range []string{"a", "b"} {
		suffix := "@sha256:" + strings.Repeat(digit, 64)
		if p.Coverage("ghcr.io/org/service"+suffix) != "exception" || p.Coverage("ghcr.io/org/service-other"+suffix) != "uncovered" {
			t.Fatal("incorrect repository match")
		}
	}
}

func TestWorkflowRefs(t *testing.T) {
	public := Template{Issuer: "https://token.actions.githubusercontent.com"}
	private := public
	private.SourceRepository = "org/source"
	for _, c := range []struct {
		ref   string
		trust Template
		valid bool
	}{
		{"refs/tags/v1.2.3", public, true},
		{"refs/tags/v*", public, true},
		{"refs/heads/v*", public, true},
		{"*", private, true},
		{"*", public, false},
		{"refs/*", public, false},
		{"refs/pull/*", public, false},
		{"refs/tags/*-rc", public, false},
		{"v*", private, false},
	} {
		s := Signer{Repository: "org/ci", Workflow: "release.yml", Ref: c.ref}
		if id, err := identity(s, c.trust); (err == nil) != c.valid {
			t.Errorf("%q: %q %v", c.ref, id, err)
		}
	}
	if _, err := identity(Signer{Identity: "https://github.com/*"}, private); err == nil {
		t.Error("accepted a pattern as a full identity")
	}
}
