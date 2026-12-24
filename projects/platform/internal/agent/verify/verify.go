// Package verify checks immutable public image references against compiled policy.
package verify

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/evidence"
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
)

const sign = "https://sigstore.dev/cosign/sign/v1"

type Verifier struct{ evidence evidence.Client }

func New(dir string) (Verifier, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return Verifier{}, err
	}
	return Verifier{evidence.Client{Cache: dir}}, nil
}

// CheckCached prefers stored evidence, so a known image starts without its registry.
func (v Verifier) CheckCached(ctx context.Context, p imageguard.Policy, repo, digest string) (string, error) {
	if _, matched := p.Lookup(repo); !matched {
		return v.Check(ctx, p, repo, digest)
	}
	var verdict string
	err := v.evidence.Cached(repo+"@"+digest, func(c evidence.Client) (err error) {
		verdict, err = Verifier{c}.Check(ctx, p, repo, digest)
		return err
	})
	if err != nil {
		return "", err
	}
	return verdict, nil
}

func (v Verifier) Check(ctx context.Context, p imageguard.Policy, repo, digest string) (string, error) {
	id := repo + "@" + digest
	image, err := v.evidence.Open(id)
	if err != nil {
		return "", err
	}
	rule, ok := p.Lookup(repo)
	if !ok {
		if p.Unsigned[id] || p.Unsigned[repo] {
			return "exception", nil
		}
		return "", errors.New("no matching rule")
	}
	signer, err := v.signer(ctx, rule)
	if err != nil {
		return "", err
	}
	predicate := rule.Trust.PredicateType
	if predicate == "" {
		predicate = sign
	}
	bundleErr := bundles(ctx, image, signer, predicate)
	if bundleErr == nil {
		return "verified", nil
	}
	if predicate != sign {
		return "", bundleErr
	}
	err = image.VerifySignatureTag(ctx, signer)
	if err == nil {
		return "verified", nil
	}
	if errors.Is(bundleErr, evidence.SignatureMissing) {
		return "", err
	}
	return "", errors.Join(bundleErr, err)
}

// signer translates a rule and loads its trust material.
func (v Verifier) signer(ctx context.Context, rule imageguard.Rule) (evidence.Signer, error) {
	trust := rule.Trust
	s := evidence.Signer{SkipTransparencyLog: trust.TransparencyLog == "disabled", SkipCertificateTransparency: trust.CertificateTransparency == "disabled"}
	authority := evidence.Sigstore
	switch trust.TrustRoot {
	case "github":
		if trust.SourceRepository == "" || trust.SourceRef == "" || trust.PredicateType != "https://slsa.dev/provenance/v1" {
			return s, errors.New("missing GitHub source constraints")
		}
		authority = evidence.GitHub
		s.SignedTimestamps = true
		s.SourceRepository = trust.SourceRepository
		s.SourceRef = trust.SourceRef
	case "", "sigstore":
	default:
		return s, errors.New("unsupported trust root")
	}
	var err error
	if trust.PublicKeyURL != "" {
		s.Key, err = v.evidence.Key(ctx, trust.PublicKeyURL, trust.SPKISHA256)
		return s, err
	}
	if rule.Identity == "" || trust.Issuer == "" {
		return s, errors.New("missing certificate identity")
	}
	s.Issuer = trust.Issuer
	s.Subject, s.SubjectRegExp = subject(rule.Identity)
	s.Trust, err = v.evidence.Trust(ctx, authority)
	return s, err
}

// Compile only leaves a * at the end of the workflow ref.
func subject(id string) (exact, pattern string) {
	if prefix, ok := strings.CutSuffix(id, "*"); ok {
		return "", "^" + regexp.QuoteMeta(prefix) + "[^@]+$"
	}
	return id, ""
}

func bundles(ctx context.Context, image *evidence.Image, signer evidence.Signer, predicate string) error {
	referrers, err := image.Referrers(ctx, "")
	if err != nil {
		return err
	}
	var problem error = evidence.SignatureMissing
	for _, r := range referrers {
		// GHCR can omit predicate annotations. Select on the DSSE payload
		// and require verification of that same bundle against the image.
		b, err := image.Bundle(ctx, r)
		if err != nil {
			problem = err
			continue
		}
		if b.PredicateType != predicate {
			continue
		}
		if _, err = image.Verify(ctx, b, signer); err != nil {
			problem = err
			continue
		}
		return nil
	}
	return problem
}
