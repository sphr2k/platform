package verify

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sphr2k/ci/evidence"
	"github.com/sphr2k/ci/evidence/evidencetest"
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
	"oras.land/oras-go/v2/registry/remote/auth"
)

func TestUnsignedIsExactAndNeverFallback(t *testing.T) {
	repo := "ghcr.io/example/image"
	digest := "sha256:" + strings.Repeat("a", 64)
	p := imageguard.Policy{Unsigned: map[string]bool{repo + "@" + digest: true}}
	var v Verifier
	if got, err := v.Check(t.Context(), p, repo, digest); err != nil || got != "exception" {
		t.Fatal(got, err)
	}
	if _, err := v.Check(t.Context(), p, repo, "sha256:"+strings.Repeat("b", 64)); err == nil {
		t.Fatal("unlisted digest accepted")
	}
	p.Unsigned = map[string]bool{repo: true}
	if got, err := v.Check(t.Context(), p, repo, "sha256:"+strings.Repeat("b", 64)); err != nil || got != "exception" {
		t.Fatal(got, err)
	}
	if _, err := v.Check(t.Context(), p, repo+"-other", digest); err == nil {
		t.Fatal("sibling repository allowed")
	}
	p.Rules = map[string]imageguard.Rule{repo: {}}
	if _, err := v.Check(t.Context(), p, repo, digest); err == nil {
		t.Fatal("failed signer fell back to exception")
	}
}

func TestSubjectWildcard(t *testing.T) {
	const workflow = "https://github.com/org/ci/.github/workflows/release.yml@"
	if exact, pattern := subject(workflow + "refs/tags/v1"); exact != workflow+"refs/tags/v1" || pattern != "" {
		t.Fatal(exact, pattern)
	}
	_, pattern := subject(workflow + "refs/tags/v*")
	match := regexp.MustCompile(pattern).MatchString
	for id, want := range map[string]bool{
		workflow + "refs/tags/v1.2.3": true,
		workflow + "refs/heads/v1":    false,
		"https://github.com/org/ci/.github/workflows/releaseXyml@refs/tags/v1": false,
		"https://evil.example/" + workflow + "refs/tags/v1":                    false,
	} {
		if match(id) != want {
			t.Error(id)
		}
	}
}

func TestBundlesSelectPredicateAndSigner(t *testing.T) {
	image, err := evidence.Client{Transport: evidencetest.New(t)}.Open(evidencetest.Ref)
	if err != nil {
		t.Fatal(err)
	}
	const workflow = "https://github.com/sphr2k/ci/.github/workflows/platform-kairos-release.yml@"
	signer := evidence.Signer{
		Trust: evidencetest.Trust(t), Issuer: "https://token.actions.githubusercontent.com",
		SourceRepository: "sphr2k/platform", SourceRef: "refs/heads/main",
		SignedTimestamps: true, SkipTransparencyLog: true, SkipCertificateTransparency: true,
	}
	signer.Subject, signer.SubjectRegExp = subject(workflow + "*")
	if err = bundles(t.Context(), image, signer, "https://slsa.dev/provenance/v1"); err != nil {
		t.Fatal(err)
	}
	if err = bundles(t.Context(), image, signer, sign); !errors.Is(err, evidence.SignatureMissing) {
		t.Fatal(err)
	}
	signer.SourceRef = "refs/heads/other"
	if err = bundles(t.Context(), image, signer, "https://slsa.dev/provenance/v1"); !errors.Is(err, evidence.SignerMismatch) {
		t.Fatal(err)
	}
}

func TestLoginsOfK3s(t *testing.T) {
	file := filepath.Join(t.TempDir(), "registries.yaml")
	login := func(host string) (auth.Credential, error) { return logins(file)(t.Context(), host) }
	if got, err := login("dhi.io"); err != nil || got != auth.EmptyCredential {
		t.Fatal("without the file", err)
	}
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("mirrors: {}\nconfigs:\n  dhi.io:\n    auth:\n      username: user\n      password: secret\n")
	if got, err := login("dhi.io"); err != nil || got != (auth.Credential{Username: "user", Password: "secret"}) {
		t.Fatal("dhi.io", err)
	}
	if got, err := login("ghcr.io"); err != nil || got != auth.EmptyCredential {
		t.Fatal("sent the login to another registry", err)
	}
	write("configs: [secret")
	if _, err := login("dhi.io"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatal(err)
	}
}
