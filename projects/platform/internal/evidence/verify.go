package evidence

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/google/go-containerregistry/pkg/authn"
	ggcr "github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	oci "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
	"google.golang.org/protobuf/encoding/protojson"
)

// Signer states who must have signed and which proofs the signature needs.
// It is either a public key or a certificate identity from a trust root.
type Signer struct {
	Key   signature.Verifier
	Trust root.TrustedMaterial

	Issuer string
	// Subject is exact. SubjectRegExp must be anchored by the caller.
	Subject, SubjectRegExp string
	// SourceRepository and SourceRef restrict the calling GitHub workflow.
	SourceRepository, SourceRef string

	SignedTimestamps            bool
	SkipTransparencyLog         bool
	SkipCertificateTransparency bool
}

// Validate rejects a signer that would accept any certificate.
func (s Signer) Validate() error {
	if s.Key == nil && (s.Trust == nil || s.Issuer == "" || s.Subject == "" && s.SubjectRegExp == "") {
		return TrustUnavailable.wrap(errors.New("missing key or certificate identity"))
	}
	return nil
}

func (s Signer) options() (*cosign.CheckOpts, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	opts := &cosign.CheckOpts{
		TrustedMaterial: s.Trust, SigVerifier: s.Key, MaxWorkers: 2, Offline: true,
		IgnoreTlog: s.SkipTransparencyLog, IgnoreSCT: s.SkipCertificateTransparency, UseSignedTimestamps: s.SignedTimestamps,
		CertGithubWorkflowRepository: s.SourceRepository, CertGithubWorkflowRef: s.SourceRef,
	}
	if s.Key == nil {
		opts.Identities = []cosign.Identity{{Issuer: s.Issuer, Subject: s.Subject, SubjectRegExp: s.SubjectRegExp}}
	}
	return opts, nil
}

// Claims come from a verified bundle. The certificate fields are set by the
// issuer and stay empty for a key. Subjects and Predicate are signer input.
type Claims struct {
	// Signer is the certificate identity, for GitHub the workflow URI with ref.
	Signer, SignerDigest, Issuer              string
	RunnerEnvironment, RunInvocation          string
	SourceRepository, SourceDigest, SourceRef string

	Subjects      []Subject
	PredicateType string
	Predicate     json.RawMessage
}

type Subject struct{ Name, SHA256 string }

// Verify checks the bundle against the image digest and the signer.
func (i *Image) Verify(ctx context.Context, b *Bundle, s Signer) (Claims, error) {
	opts, err := s.options()
	if err != nil {
		return Claims{}, err
	}
	raw, err := hex.DecodeString(i.digest.Encoded())
	if err != nil {
		return Claims{}, err
	}
	result, err := cosign.VerifyNewBundle(ctx, opts, verify.WithArtifactDigest("sha256", raw), b.signed)
	if err != nil {
		return Claims{}, bundleError(err)
	}
	return claims(result)
}

func claims(r *verify.VerificationResult) (Claims, error) {
	var c Claims
	if r.Signature != nil && r.Signature.Certificate != nil {
		cert := r.Signature.Certificate
		c = Claims{
			Signer: cert.SubjectAlternativeName, SignerDigest: cert.BuildSignerDigest, Issuer: cert.Issuer,
			RunnerEnvironment: cert.RunnerEnvironment, RunInvocation: cert.RunInvocationURI,
			SourceRepository: cert.SourceRepositoryURI, SourceDigest: cert.SourceRepositoryDigest, SourceRef: cert.SourceRepositoryRef,
		}
	}
	if r.Statement == nil {
		return c, nil
	}
	c.PredicateType = r.Statement.GetPredicateType()
	for _, s := range r.Statement.GetSubject() {
		c.Subjects = append(c.Subjects, Subject{s.GetName(), s.GetDigest()["sha256"]})
	}
	if p := r.Statement.GetPredicate(); p != nil {
		raw, err := protojson.Marshal(p)
		if err != nil {
			return Claims{}, EvidenceInvalid.wrap(err)
		}
		c.Predicate = raw
	}
	return c, nil
}

// VerifySignatureTag checks signatures in the older cosign tag format. cosign
// reads them only through its own registry client, so this does not use oras-go.
func (i *Image) VerifySignatureTag(ctx context.Context, s Signer) error {
	opts, err := s.options()
	if err != nil {
		return err
	}
	opts.RegistryClientOpts = []oci.Option{oci.WithRemoteOptions(ggcr.WithAuth(authn.Anonymous), ggcr.WithContext(ctx), ggcr.WithTransport(i.transport))}
	opts.ClaimVerifier = cosign.SimpleClaimVerifier
	signatures, _, err := cosign.VerifyImageSignatures(ctx, i.ref, opts)
	if err != nil {
		return signatureTagError(err)
	}
	if len(signatures) == 0 {
		return SignatureMissing
	}
	return nil
}
