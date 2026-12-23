package verify

import (
	"regexp"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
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

func TestBundlePredicateFromPayload(t *testing.T) {
	if !matchesPredicate([]byte(`{"predicateType":"https://sigstore.dev/cosign/sign/v1"}`), sign) {
		t.Fatal("missing registry annotations must not hide a Cosign statement")
	}
	for _, raw := range []string{`{"predicateType":"https://slsa.dev/provenance/v1"}`, `{}`, `null`, `{`} {
		if matchesPredicate([]byte(raw), sign) {
			t.Fatal("unrelated or malformed payload selected", raw)
		}
	}
}

func TestSubjectWildcard(t *testing.T) {
	const workflow = "https://github.com/org/ci/.github/workflows/release.yml@"
	if id := subject("issuer", workflow+"refs/tags/v1"); id.Subject != workflow+"refs/tags/v1" || id.SubjectRegExp != "" {
		t.Fatal(id)
	}
	match := regexp.MustCompile(subject("issuer", workflow+"refs/tags/v*").SubjectRegExp).MatchString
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
