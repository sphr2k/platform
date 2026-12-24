package hostupdate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sphr2k/platform/projects/platform/internal/evidence"
)

const (
	bundleType   = "application/vnd.dev.sigstore.bundle.v0.3+json"
	buildType    = "https://slsa.dev/provenance/v1"
	approvalType = "https://github.com/sphr2k/ci/blob/main/docs/evidence.md#platform-kairos-approval-v1"
	issuer       = "https://token.actions.githubusercontent.com"
	sourceRepo   = "https://github.com/sphr2k/platform"
)

var invocation = regexp.MustCompile(`^https://github\.com/sphr2k/platform/actions/runs/([1-9][0-9]*)/attempts/([1-9][0-9]*)$`)

// Verify uses anonymous registry access and a fresh trust root.
func Verify(ctx context.Context, ref string) (Release, error) {
	if !image.MatchString(ref) {
		return Release{}, blocked
	}
	return verifyProfile(ctx, ref, clusterHosts)
}

func verifyProfile(ctx context.Context, ref string, host profile) (Release, error) {
	dir, err := os.MkdirTemp("", "kairos-evidence-")
	if err != nil {
		return Release{}, err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	client := evidence.Client{Cache: dir}
	trust, err := client.Trust(ctx, evidence.GitHub)
	if err != nil {
		return Release{}, err
	}
	return verifyRelease(ctx, client, trust, ref, host)
}

func verifyRelease(ctx context.Context, client evidence.Client, trust root.TrustedMaterial, ref string, host profile) (Release, error) {
	img, err := client.Open(ref)
	if err != nil {
		return Release{}, err
	}
	manifest, err := img.Manifest(ctx)
	if err != nil {
		return Release{}, err
	}
	if host.variant != "" && !host.index(manifest) {
		return Release{}, blocked
	}
	bundles, err := collect(ctx, img)
	if err != nil {
		return Release{}, err
	}
	builds, err := check(ctx, img, bundles, trust, "release", buildType, host.revisions)
	if err != nil {
		return Release{}, fmt.Errorf("build evidence: %w", err)
	}
	approvals, err := check(ctx, img, bundles, trust, "approve", approvalType, host.revisions)
	if err != nil {
		return Release{}, fmt.Errorf("approval evidence: %w", err)
	}
	return selectProfile(ref, builds, approvals, host)
}

// collect rejects the whole set if one attached bundle is malformed.
func collect(ctx context.Context, img *evidence.Image) ([]*evidence.Bundle, error) {
	referrers, err := img.Referrers(ctx, bundleType)
	if err != nil {
		return nil, err
	}
	if len(referrers) == 0 {
		return nil, evidence.SignatureMissing
	}
	if len(referrers) > 64 {
		return nil, blocked
	}
	var bundles []*evidence.Bundle
	for _, r := range referrers {
		b, err := img.Bundle(ctx, r)
		if err != nil {
			return nil, err
		}
		if b.Subject != img.Digest() || b.ArtifactType != bundleType || b.MediaType != bundleType {
			return nil, blocked
		}
		bundles = append(bundles, b)
	}
	return bundles, nil
}

type claim struct {
	Evidence
	predicate json.RawMessage
}

// signerPattern matches the certificate identity of one workflow file at any
// ref. accept pins the commit through the signer digest.
func signerPattern(workflow string) string {
	return "^" + regexp.QuoteMeta("https://github.com/"+workflow) + "@(refs/.*|[0-9a-f]+)$"
}

func check(ctx context.Context, img *evidence.Image, bundles []*evidence.Bundle, trust root.TrustedMaterial, kind, typ string, revisions []string) ([]claim, error) {
	workflow := workflowRoot + kind + ".yml"
	// GitHub's authority proves the signing time with a signed timestamp and
	// writes no transparency log.
	signer := evidence.Signer{
		Trust: trust, Issuer: issuer, SubjectRegExp: signerPattern(workflow),
		SignedTimestamps: true, SkipTransparencyLog: true, SkipCertificateTransparency: true,
	}
	var claims []claim
	var problem error = evidence.SignatureMissing
	for _, b := range bundles {
		if b.PredicateType != typ {
			continue
		}
		verified, err := img.Verify(ctx, b, signer)
		if err != nil {
			problem = err
			continue
		}
		c, err := accept(verified, workflow, typ, revisions)
		if err != nil {
			problem = err
			continue
		}
		claims = append(claims, c)
	}
	if len(claims) == 0 {
		return nil, problem
	}
	return claims, nil
}

// accept applies every rule on who may build or approve a Kairos image.
func accept(c evidence.Claims, workflow, typ string, revisions []string) (claim, error) {
	for _, rule := range []struct {
		name string
		ok   bool
	}{
		{"issuer", c.Issuer == issuer},
		{"signer workflow", regexp.MustCompile(signerPattern(workflow)).MatchString(c.Signer)},
		{"signer digest", slices.Contains(revisions, c.SignerDigest)},
		{"runner environment", c.RunnerEnvironment == "github-hosted"},
		{"source repository", c.SourceRepository == sourceRepo},
		{"source ref", c.SourceRef == "refs/heads/main"},
		{"source commit", commitID.MatchString(c.SourceDigest)},
		{"run invocation", invocation.MatchString(c.RunInvocation)},
	} {
		if !rule.ok {
			return claim{}, fmt.Errorf("%w: %s", evidence.SignerMismatch, rule.name)
		}
	}
	if c.PredicateType != typ || len(c.Subjects) != 1 {
		return claim{}, fmt.Errorf("%w: statement", evidence.EvidenceInvalid)
	}
	run := invocation.FindStringSubmatch(c.RunInvocation)
	sub := c.Subjects[0]
	return claim{Evidence{sub.Name + "@sha256:" + sub.SHA256, workflow, c.SignerDigest, c.SourceDigest, run[1], run[2], typ}, c.Predicate}, nil
}

func selectProfile(ref string, builds, approvals []claim, host profile) (Release, error) {
	var best Release
	for _, a := range approvals {
		var p Approval
		if json.Unmarshal(a.predicate, &p) != nil {
			continue
		}
		for _, b := range builds {
			r, err := matchApproval(b.Evidence, a.Evidence, p, host)
			if err == nil && r.Image == ref && r.Sequence > best.Sequence {
				best = r
			}
		}
	}
	if best.Sequence == 0 {
		return Release{}, blocked
	}
	return best, nil
}
