// Package verify checks immutable public image references against compiled policy.
package verify

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	oci "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	sg "github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
)

// TUF bootstrap metadata from cli/cli v2.108.0,
// pkg/cmd/attestation/verification/embed/tuf-repo.github.com/root.json.
// The TUF client rotates this initial root before loading current trust material.
//
//go:embed github-root.json
var githubRoot []byte

const sign = "https://sigstore.dev/cosign/sign/v1"

type Verifier struct {
	Cache     string
	Root      root.TrustedMaterial
	transport http.RoundTripper
	offline   bool
}

func New(ctx context.Context, dir string) (Verifier, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return Verifier{}, err
	}
	return Verifier{Cache: dir}, nil
}

func (v Verifier) trust(ctx context.Context, github bool) (root.TrustedMaterial, error) {
	opts := tuf.DefaultOptions().WithContext(ctx).WithCachePath(filepath.Join(v.Cache, "tuf"))
	if github {
		opts = opts.WithCachePath(filepath.Join(v.Cache, "github")).WithRepositoryBaseURL("https://tuf-repo.github.com").WithRoot(githubRoot)
	}
	if v.offline {
		opts = opts.WithForceCache()
	}
	if err := prepareRoots(opts, v.offline); err != nil {
		return nil, err
	}
	r, err := root.FetchTrustedRootWithOptions(opts)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (v Verifier) Check(ctx context.Context, p imageguard.Policy, repo, digest string) (string, error) {
	id := repo + "@" + digest
	ref, err := name.NewDigest(id, name.StrictValidation)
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
	trust := rule.Trust
	if trust.TrustRoot == "github" {
		if trust.SourceRepository == "" || trust.SourceRef == "" || trust.PredicateType != "https://slsa.dev/provenance/v1" {
			return "", errors.New("missing GitHub source constraints")
		}
		v.Root, err = v.trust(ctx, true)
		if err != nil {
			return "", err
		}
	} else if trust.TrustRoot != "" && trust.TrustRoot != "sigstore" {
		return "", errors.New("unsupported trust root")
	}
	if trust.Issuer != "" && v.Root == nil {
		v.Root, err = v.trust(ctx, false)
		if err != nil {
			return "", err
		}
	}
	if v.transport == nil {
		v.transport = remote.DefaultTransport
	}
	registry := []oci.Option{oci.WithRemoteOptions(remote.WithAuth(authn.Anonymous), remote.WithContext(ctx), remote.WithTransport(v.transport))}
	opts := cosign.CheckOpts{TrustedMaterial: v.Root, RegistryClientOpts: registry, MaxWorkers: 2, Offline: true, IgnoreTlog: trust.TransparencyLog == "disabled", IgnoreSCT: trust.CertificateTransparency == "disabled"}
	if trust.TrustRoot == "github" {
		opts.UseSignedTimestamps = true
		opts.CertGithubWorkflowRepository = trust.SourceRepository
		opts.CertGithubWorkflowRef = trust.SourceRef
	}
	if trust.PublicKeyURL != "" {
		opts.SigVerifier, err = v.key(ctx, trust.PublicKeyURL, trust.SPKISHA256)
		if err != nil {
			return "", err
		}
	} else {
		if v.Root == nil || rule.Identity == "" || trust.Issuer == "" {
			return "", errors.New("missing trust material")
		}
		opts.Identities = []cosign.Identity{subject(trust.Issuer, rule.Identity)}
	}
	predicate := trust.PredicateType
	if predicate == "" {
		predicate = sign
	}
	bundleErr := bundles(ctx, ref, &opts, predicate)
	if bundleErr == nil {
		return "verified", nil
	}
	if predicate != sign {
		return "", bundleErr
	}
	opts.ClaimVerifier = cosign.SimpleClaimVerifier
	sigs, _, err := cosign.VerifyImageSignatures(ctx, ref, &opts)
	if err != nil {
		return "", errors.Join(bundleErr, err)
	}
	if len(sigs) == 0 {
		return "", errors.New("missing signature")
	}
	return "verified", nil
}

// Compile only leaves a * at the end of the workflow ref.
func subject(issuer, id string) cosign.Identity {
	if prefix, ok := strings.CutSuffix(id, "*"); ok {
		return cosign.Identity{Issuer: issuer, SubjectRegExp: "^" + regexp.QuoteMeta(prefix) + "[^@]+$"}
	}
	return cosign.Identity{Issuer: issuer, Subject: id}
}

func bundles(ctx context.Context, ref name.Digest, opts *cosign.CheckOpts, predicate string) error {
	index, err := oci.Referrers(ref, "", opts.RegistryClientOpts...)
	if err != nil {
		return err
	}
	raw, err := hex.DecodeString(ref.DigestStr()[7:])
	if err != nil {
		return err
	}
	problem := errors.New("no matching signed bundle")
	for _, m := range index.Manifests {
		// GHCR can omit predicate annotations. Select on the DSSE payload
		// and require verification of that same bundle against the image.
		b, e := oci.Bundle(ref.Context().Digest(m.Digest.String()), opts.RegistryClientOpts...)
		if e != nil {
			problem = e
			continue
		}
		if !matchesPredicate(b.GetDsseEnvelope().GetPayload(), predicate) {
			continue
		}
		if _, e = cosign.VerifyNewBundle(ctx, opts, sg.WithArtifactDigest("sha256", raw), b); e != nil {
			problem = e
			continue
		}
		return nil
	}
	return problem
}

func matchesPredicate(payload []byte, expected string) bool {
	var statement struct {
		PredicateType string `json:"predicateType"`
	}
	return expected != "" && json.Unmarshal(payload, &statement) == nil && statement.PredicateType == expected
}

func (v Verifier) key(ctx context.Context, url, pin string) (signature.Verifier, error) {
	if pin == "" {
		return nil, errors.New("missing SPKI pin")
	}
	path := filepath.Join(v.Cache, fmt.Sprintf("key-%x", sha256.Sum256([]byte(url+pin))))
	data, err := os.ReadFile(path)
	missing := os.IsNotExist(err)
	if missing && v.offline {
		return nil, err
	}
	if missing {
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if e != nil {
			return nil, e
		}
		client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		res, e := client.Do(req)
		if e != nil {
			return nil, e
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nil, fmt.Errorf("key fetch: %d", res.StatusCode)
		}
		data, err = io.ReadAll(io.LimitReader(res.Body, 65537))
	}
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if len(data) > 65536 || block == nil || block.Type != "PUBLIC KEY" || fmt.Sprintf("%x", sha256.Sum256(block.Bytes)) != pin {
		return nil, errors.New("invalid or untrusted public key")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	verifier, err := signature.LoadVerifier(pub, crypto.SHA512)
	if err != nil {
		return nil, err
	}
	if missing {
		if err = os.WriteFile(path, data, 0600); err != nil {
			return nil, err
		}
	}
	return verifier, nil
}
