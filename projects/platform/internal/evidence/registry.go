// Package evidence fetches signatures and attestations of public images,
// verifies them and returns the signed claims. Callers decide which claims
// they accept.
package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	ggcr "github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/errcode"
	"oras.land/oras-go/v2/registry/remote/retry"
)

const maxManifestBytes = 4 << 20

// Client reads registries anonymously. Cache is a directory for trust roots,
// pinned keys and evidence. Trust, Key and Cached need it.
type Client struct {
	Cache     string
	Transport http.RoundTripper
	offline   bool
}

func (c Client) transport() http.RoundTripper {
	if c.Transport != nil {
		return c.Transport
	}
	return ggcr.DefaultTransport
}

func (c Client) repository(ref string) (*remote.Repository, error) {
	repo, err := remote.NewRepository(ref)
	if err != nil {
		return nil, err
	}
	repo.Client = &auth.Client{Client: &http.Client{Transport: retry.NewTransport(c.transport())}, Cache: auth.NewCache()}
	return repo, nil
}

// Resolve returns the digest behind a tag.
func (c Client) Resolve(ctx context.Context, tag string) (string, error) {
	repo, err := c.repository(tag)
	if err != nil {
		return "", err
	}
	desc, err := repo.Resolve(ctx, repo.Reference.Reference)
	if err != nil {
		return "", registryError(err)
	}
	return desc.Digest.String(), nil
}

// Image is one immutable image and the evidence attached to it.
type Image struct {
	repo      *remote.Repository
	ref       name.Digest
	digest    digest.Digest
	transport http.RoundTripper
}

// Open needs a full reference with a sha256 digest. It does not use the network.
func (c Client) Open(ref string) (*Image, error) {
	parsed, err := name.NewDigest(ref, name.StrictValidation)
	if err != nil {
		return nil, err
	}
	repo, err := c.repository(ref)
	if err != nil {
		return nil, err
	}
	return &Image{repo: repo, ref: parsed, digest: digest.Digest(parsed.DigestStr()), transport: c.transport()}, nil
}

// Digest is the digest the image was opened with.
func (i *Image) Digest() digest.Digest { return i.digest }

// Manifest returns the image manifest or index.
func (i *Image) Manifest(ctx context.Context) ([]byte, error) {
	raw, err := i.manifest(ctx, i.digest)
	return raw, registryError(err)
}

func (i *Image) manifest(ctx context.Context, id digest.Digest) ([]byte, error) {
	if err := sha256Only(id); err != nil {
		return nil, err
	}
	desc, body, err := i.repo.Manifests().FetchReference(ctx, id.String())
	if err != nil {
		return nil, err
	}
	defer body.Close()
	return read(body, desc, maxManifestBytes)
}

// read checks size and digest.
func read(body io.Reader, desc ocispec.Descriptor, limit int64) ([]byte, error) {
	if desc.Size > limit {
		return nil, fmt.Errorf("%s: %w", desc.Digest, errdef.ErrSizeExceedsLimit)
	}
	return content.ReadAll(body, desc)
}

func sha256Only(id digest.Digest) error {
	if err := id.Validate(); err != nil {
		return err
	}
	if id.Algorithm() != digest.SHA256 {
		return digest.ErrDigestUnsupported
	}
	return nil
}

// Referrers lists what is attached to the image. An empty artifact type lists
// everything.
func (i *Image) Referrers(ctx context.Context, artifactType string) ([]ocispec.Descriptor, error) {
	var found []ocispec.Descriptor
	list := func() error {
		found = nil
		return i.repo.Referrers(ctx, ocispec.Descriptor{Digest: i.digest}, artifactType, func(page []ocispec.Descriptor) error {
			found = append(found, page...)
			return nil
		})
	}
	err := list()
	// Some registries answer the referrers API with these codes instead of a
	// plain 404. oras-go then gives up without trying the referrers tag.
	if e, ok := errors.AsType[*errcode.ErrorResponse](err); ok && slices.Contains([]int{http.StatusBadRequest, http.StatusNotFound, http.StatusNotAcceptable}, e.StatusCode) {
		if err = i.repo.SetReferrersCapability(false); err == nil {
			err = list()
		}
	}
	if err != nil {
		return nil, registryError(err)
	}
	return found, nil
}

// Bundle is a fetched but unverified Sigstore bundle. Its fields only help to
// select a bundle; trust the Claims from Verify.
type Bundle struct {
	Subject                                digest.Digest
	ArtifactType, MediaType, PredicateType string

	signed *bundle.Bundle
}

// Bundle fetches the single bundle that a referrer carries.
func (i *Image) Bundle(ctx context.Context, referrer ocispec.Descriptor) (*Bundle, error) {
	raw, err := i.manifest(ctx, referrer.Digest)
	if err != nil {
		return nil, registryError(err)
	}
	var m ocispec.Manifest
	if err = json.Unmarshal(raw, &m); err != nil {
		return nil, EvidenceInvalid.wrap(err)
	}
	if len(m.Layers) != 1 || !strings.HasPrefix(m.Layers[0].MediaType, "application/vnd.dev.sigstore.bundle") {
		return nil, EvidenceInvalid.wrap(errors.New("expected exactly one bundle layer"))
	}
	layer := m.Layers[0]
	if err = sha256Only(layer.Digest); err != nil {
		return nil, EvidenceInvalid.wrap(err)
	}
	body, err := i.repo.Blobs().Fetch(ctx, layer)
	if err != nil {
		return nil, registryError(err)
	}
	defer body.Close()
	if raw, err = read(body, layer, maxEvidenceBytes); err != nil {
		return nil, registryError(err)
	}
	b := &Bundle{ArtifactType: m.ArtifactType, MediaType: layer.MediaType, signed: &bundle.Bundle{}}
	if m.Subject != nil {
		b.Subject = m.Subject.Digest
	}
	if err = b.signed.UnmarshalJSON(raw); err != nil {
		return nil, EvidenceInvalid.wrap(err)
	}
	if !b.signed.MinVersion("v0.3") {
		return nil, EvidenceInvalid.wrap(errors.New("bundle version too old"))
	}
	b.PredicateType = predicateType(b.signed.GetDsseEnvelope().GetPayload())
	return b, nil
}

func predicateType(payload []byte) string {
	var statement struct {
		PredicateType string `json:"predicateType"`
	}
	if json.Unmarshal(payload, &statement) != nil {
		return ""
	}
	return statement.PredicateType
}
