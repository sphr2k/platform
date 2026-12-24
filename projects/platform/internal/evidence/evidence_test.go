package evidence

import (
	"bytes"
	"errors"
	"net/http"
	"testing"

	"github.com/sphr2k/platform/projects/platform/internal/evidence/evidencetest"
)

const (
	provenance = "https://slsa.dev/provenance/v1"
	builder    = "https://github.com/sphr2k/ci/.github/workflows/platform-kairos-release.yml@6cc2a126ddbbaf34a9d8bb517759fcce0ea971bc"
)

func githubSigner(t *testing.T) Signer {
	return Signer{Trust: evidencetest.Trust(t), Issuer: "https://token.actions.githubusercontent.com", Subject: builder, SignedTimestamps: true, SkipTransparencyLog: true, SkipCertificateTransparency: true}
}

func verifyBuild(t *testing.T, c Client, s Signer) (Claims, error) {
	t.Helper()
	img, err := c.Open(evidencetest.Ref)
	if err != nil {
		t.Fatal(err)
	}
	referrers, err := img.Referrers(t.Context(), "")
	if err != nil {
		return Claims{}, err
	}
	for _, r := range referrers {
		b, err := img.Bundle(t.Context(), r)
		if err != nil {
			return Claims{}, err
		}
		if b.PredicateType == provenance {
			return img.Verify(t.Context(), b, s)
		}
	}
	return Claims{}, SignatureMissing
}

func TestVerifiedClaims(t *testing.T) {
	c, err := verifyBuild(t, Client{Transport: evidencetest.New(t)}, githubSigner(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Subjects) != 1 || c.Subjects[0].Name+"@sha256:"+c.Subjects[0].SHA256 != evidencetest.Ref || !bytes.Contains(c.Predicate, []byte("buildDefinition")) {
		t.Fatal(c)
	}
	c.Subjects, c.Predicate = nil, nil
	for got, want := range map[string]string{
		c.Signer:            builder,
		c.SignerDigest:      "6cc2a126ddbbaf34a9d8bb517759fcce0ea971bc",
		c.Issuer:            "https://token.actions.githubusercontent.com",
		c.RunnerEnvironment: "github-hosted",
		c.RunInvocation:     "https://github.com/sphr2k/platform/actions/runs/51559587350/attempts/1",
		c.SourceRepository:  "https://github.com/sphr2k/platform",
		c.SourceDigest:      "e2c679a29d5337e9fb9da8e19999d2df467be4a9",
		c.SourceRef:         "refs/heads/main",
		c.PredicateType:     provenance,
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestReasons(t *testing.T) {
	valid := githubSigner(t)
	for name, test := range map[string]struct {
		want   Reason
		change func(*evidencetest.Registry, *Signer)
	}{
		"other workflow":    {SignerMismatch, func(_ *evidencetest.Registry, s *Signer) { s.Subject = "https://github.com/sphr2k/ci/other" }},
		"other issuer":      {SignerMismatch, func(_ *evidencetest.Registry, s *Signer) { s.Issuer = "https://example.com" }},
		"other repository":  {SignerMismatch, func(_ *evidencetest.Registry, s *Signer) { s.SourceRepository = "sphr2k/other" }},
		"other ref":         {SignerMismatch, func(_ *evidencetest.Registry, s *Signer) { s.SourceRef = "refs/heads/other" }},
		"no identity":       {TrustUnavailable, func(_ *evidencetest.Registry, s *Signer) { s.Subject = "" }},
		"log entry missing": {SignatureInvalid, func(_ *evidencetest.Registry, s *Signer) { s.SkipTransparencyLog = false }},
		"nothing attached":  {SignatureMissing, func(r *evidencetest.Registry, _ *Signer) { r.Referrers = nil }},
		"access denied":     {RegistryDenied, func(r *evidencetest.Registry, _ *Signer) { r.Status = http.StatusForbidden }},
		"registry error":    {RegistryUnavailable, func(r *evidencetest.Registry, _ *Signer) { r.Status = http.StatusGone }},
		"changed content": {EvidenceInvalid, func(r *evidencetest.Registry, _ *Signer) {
			for d, content := range r.Content {
				r.Content[d] = append(bytes.Clone(content), ' ')
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			registry, signer := evidencetest.New(t), valid
			test.change(registry, &signer)
			_, err := verifyBuild(t, Client{Transport: registry}, signer)
			if reason, ok := errors.AsType[Reason](err); !ok || reason != test.want || !errors.Is(err, test.want) {
				t.Fatal(err)
			}
		})
	}
}

func TestCachedReplaysWithoutRegistry(t *testing.T) {
	registry := evidencetest.New(t)
	c := Client{Cache: t.TempDir(), Transport: registry}
	signer := githubSigner(t)
	check := func(c Client) error {
		_, err := verifyBuild(t, c, signer)
		return err
	}
	if err := c.Cached(evidencetest.Ref, check); err != nil {
		t.Fatal(err)
	}
	registry.Status = http.StatusForbidden
	if err := c.Cached(evidencetest.Ref, check); err != nil {
		t.Fatal(err)
	}
	signer.Subject += "0"
	if err := c.Cached(evidencetest.Ref, check); !errors.Is(err, RegistryDenied) {
		t.Fatal("stored evidence bypassed the current signer", err)
	}
}

func TestResolve(t *testing.T) {
	registry := evidencetest.New(t)
	img, _ := Client{}.Open(evidencetest.Ref)
	tag := "ghcr.io/sphr2k/platform/kairos-edge:" + "sha256-" + img.Digest().Encoded()
	if _, err := (Client{Transport: registry}).Resolve(t.Context(), tag); err == nil {
		t.Fatal("accepted a tag without a digest header")
	}
	if _, err := (Client{Transport: registry}).Resolve(t.Context(), "ghcr.io/sphr2k/platform/kairos-edge:missing"); !errors.Is(err, NotFound) {
		t.Fatal(err)
	}
	for _, ref := range []string{"ghcr.io/sphr2k/platform/kairos-edge:latest", "ghcr.io/sphr2k/platform/kairos-edge", "kairos-edge@" + img.Digest().String()} {
		if _, err := (Client{}).Open(ref); err == nil {
			t.Fatal("opened", ref)
		}
	}
}

func TestBundlePredicateFromPayload(t *testing.T) {
	const sign = "https://sigstore.dev/cosign/sign/v1"
	if predicateType([]byte(`{"predicateType":"`+sign+`"}`)) != sign {
		t.Fatal("missing registry annotations must not hide a Cosign statement")
	}
	for _, raw := range []string{`{"predicateType":"https://slsa.dev/provenance/v1"}`, `{}`, `null`, `{`} {
		if predicateType([]byte(raw)) == sign {
			t.Fatal("unrelated or malformed payload selected", raw)
		}
	}
}
