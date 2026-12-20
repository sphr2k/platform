// Package hostrecovery resolves verified delivery material for explicit native
// host-service recovery. Fetching material never mutates a remote host.
package hostrecovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/registry"
	"oras.land/oras-go/v2/registry/remote"
)

const (
	maxMetadata        = 2 << 20
	maxArchive         = 256 << 20
	cliArtifactType    = "application/vnd.mise.tool.v1"
	bundleArtifactType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	signingPredicate   = "https://sigstore.dev/cosign/sign/v1"
)

type OCIContent interface {
	Fetch(context.Context, ocispec.Descriptor) (io.ReadCloser, error)
	Resolve(context.Context, string) (ocispec.Descriptor, error)
	Referrers(context.Context, ocispec.Descriptor, string, func([]ocispec.Descriptor) error) error
}

type SignedIndex struct {
	Reference  string
	Descriptor ocispec.Descriptor
	Index      []byte
	Bundles    [][]byte
}

type CLIMaterial struct {
	SignedIndex
	Platform string
	Manifest []byte
	Archive  []byte
}

func ValidReference(reference string) bool {
	parsed, err := registry.ParseReference(reference)
	if err != nil || !strings.HasPrefix(parsed.Reference, "sha256:") {
		return false
	}
	hexDigest := strings.TrimPrefix(parsed.Reference, "sha256:")
	if len(hexDigest) != 64 || strings.ToLower(hexDigest) != hexDigest {
		return false
	}
	_, err = hex.DecodeString(hexDigest)
	return err == nil
}

func FetchCLI(ctx context.Context, reference, platform string) (CLIMaterial, error) {
	if !ValidReference(reference) {
		return CLIMaterial{}, errors.New("recovery requires an immutable OCI SHA256 reference")
	}
	parsed, _ := registry.ParseReference(reference)
	// All declared recovery artifacts are public. Anonymous ORAS access avoids
	// requiring operator registry credentials or installing any on the host.
	repository, err := remote.NewRepository(parsed.Registry + "/" + parsed.Repository)
	if err != nil {
		return CLIMaterial{}, err
	}
	return fetchCLI(ctx, repository, reference, platform)
}

func fetchCLI(ctx context.Context, repository OCIContent, reference, platform string) (CLIMaterial, error) {
	result := CLIMaterial{Platform: platform}
	if !ValidReference(reference) || (platform != "linux/amd64" && platform != "linux/arm64") {
		return result, errors.New("invalid recovery artifact or target platform")
	}
	parsed, _ := registry.ParseReference(reference)
	root, err := repository.Resolve(ctx, parsed.Reference)
	if err != nil {
		return result, err
	}
	if root.Digest.String() != parsed.Reference || root.MediaType != ocispec.MediaTypeImageIndex {
		return result, errors.New("recovery requires its pinned OCI platform index")
	}
	data, err := fetchBounded(ctx, repository, root, maxMetadata)
	if err != nil {
		return result, err
	}
	var index ocispec.Index
	if err = json.Unmarshal(data, &index); err != nil {
		return result, err
	}
	if index.SchemaVersion != 2 {
		return result, errors.New("unsupported recovery index schema")
	}
	var selected *ocispec.Descriptor
	for _, descriptor := range index.Manifests {
		if descriptor.Platform == nil || descriptor.Platform.OS+"/"+descriptor.Platform.Architecture != platform {
			continue
		}
		if descriptor.Platform.Variant != "" && !(platform == "linux/arm64" && descriptor.Platform.Variant == "v8") {
			continue
		}
		if selected != nil {
			return result, errors.New("ambiguous recovery platform")
		}
		copy := descriptor
		selected = &copy
	}
	if selected == nil || selected.MediaType != ocispec.MediaTypeImageManifest {
		return result, errors.New("recovery platform manifest missing")
	}
	manifestData, err := fetchBounded(ctx, repository, *selected, maxMetadata)
	if err != nil {
		return result, err
	}
	var manifest ocispec.Manifest
	if err = json.Unmarshal(manifestData, &manifest); err != nil {
		return result, err
	}
	if manifest.SchemaVersion != 2 || manifest.ArtifactType != cliArtifactType || len(manifest.Layers) != 1 || manifest.Layers[0].MediaType != "application/gzip" {
		return result, errors.New("unsupported OCI CLI archive contract")
	}
	archive, err := fetchBounded(ctx, repository, manifest.Layers[0], maxArchive)
	if err != nil {
		return result, err
	}
	bundles := [][]byte{}
	referrerCount := 0
	err = repository.Referrers(ctx, root, bundleArtifactType, func(descriptors []ocispec.Descriptor) error {
		referrerCount += len(descriptors)
		if referrerCount > 64 {
			return errors.New("too many recovery signature referrers")
		}
		for _, descriptor := range descriptors {
			raw, err := fetchBounded(ctx, repository, descriptor, maxMetadata)
			if err != nil {
				return err
			}
			var signature ocispec.Manifest
			if err = json.Unmarshal(raw, &signature); err != nil {
				return err
			}
			// Native publications may omit this hint. Cosign still verifies the
			// signing predicate and pinned index digest in the signed envelope.
			if predicate := signature.Annotations["dev.sigstore.bundle.predicateType"]; predicate != "" && predicate != signingPredicate {
				continue
			}
			if signature.Subject == nil || signature.Subject.Digest != root.Digest || signature.Subject.Size != root.Size || signature.Subject.MediaType != root.MediaType || len(signature.Layers) != 1 || signature.Layers[0].MediaType != bundleArtifactType {
				return errors.New("recovery signature does not bind the pinned index")
			}
			bundle, err := fetchBounded(ctx, repository, signature.Layers[0], maxMetadata)
			if err != nil {
				return err
			}
			bundles = append(bundles, bundle)
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	if len(bundles) == 0 {
		return result, errors.New("recovery artifact has no keyless signing bundle")
	}
	result.SignedIndex = SignedIndex{Reference: reference, Descriptor: root, Index: data, Bundles: bundles}
	result.Manifest = manifestData
	result.Archive = archive
	return result, nil
}

func fetchBounded(ctx context.Context, repository OCIContent, descriptor ocispec.Descriptor, limit int64) ([]byte, error) {
	if descriptor.Size < 1 || descriptor.Size > limit || descriptor.Digest.Algorithm().String() != "sha256" || descriptor.Digest.Validate() != nil {
		return nil, errors.New("invalid or oversized recovery OCI descriptor")
	}
	reader, err := repository.Fetch(ctx, descriptor)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, descriptor.Size+1))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if int64(len(data)) != descriptor.Size || "sha256:"+hex.EncodeToString(sum[:]) != descriptor.Digest.String() {
		return nil, fmt.Errorf("recovery OCI content mismatch for %s", descriptor.Digest)
	}
	return data, nil
}
