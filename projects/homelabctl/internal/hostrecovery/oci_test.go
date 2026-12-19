package hostrecovery

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"testing"

	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/content"
)

type memoryOCI struct {
	root      ocispec.Descriptor
	blobs     map[string][]byte
	referrers []ocispec.Descriptor
}

func (m *memoryOCI) Fetch(_ context.Context, descriptor ocispec.Descriptor) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(m.blobs[descriptor.Digest.String()])), nil
}
func (m *memoryOCI) Resolve(context.Context, string) (ocispec.Descriptor, error) { return m.root, nil }
func (m *memoryOCI) Referrers(_ context.Context, _ ocispec.Descriptor, _ string, callback func([]ocispec.Descriptor) error) error {
	return callback(m.referrers)
}
func (m *memoryOCI) add(mediaType string, data []byte) ocispec.Descriptor {
	descriptor := content.NewDescriptorFromBytes(mediaType, data)
	m.blobs[descriptor.Digest.String()] = data
	return descriptor
}
func (m *memoryOCI) addJSON(t *testing.T, mediaType string, value any) ocispec.Descriptor {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return m.add(mediaType, data)
}
func cliFixture(t *testing.T, variant string) (*memoryOCI, string) {
	t.Helper()
	repository := &memoryOCI{blobs: map[string][]byte{}}
	archiveBytes := []byte("archive bytes")
	if variant == "executable" {
		archiveBytes = recoveryArchiveFixture(t, "success")
	}
	archive := repository.add("application/gzip", archiveBytes)
	child := repository.addJSON(t, ocispec.MediaTypeImageManifest, ocispec.Manifest{Versioned: specs.Versioned{SchemaVersion: 2}, ArtifactType: cliArtifactType, Layers: []ocispec.Descriptor{archive}})
	child.Platform = &ocispec.Platform{OS: "linux", Architecture: "arm64"}
	manifests := []ocispec.Descriptor{child}
	if variant == "ambiguous" {
		manifests = append(manifests, child)
	}
	if variant == "wrong platform" {
		manifests[0].Platform.Architecture = "amd64"
	}
	repository.root = repository.addJSON(t, ocispec.MediaTypeImageIndex, ocispec.Index{Versioned: specs.Versioned{SchemaVersion: 2}, Manifests: manifests})
	bundle := repository.add(bundleArtifactType, []byte(`{"signed":"bundle"}`))
	subject := repository.root
	if variant == "foreign signature" {
		subject.Digest = child.Digest
	}
	annotations := map[string]string{"dev.sigstore.bundle.predicateType": signingPredicate}
	if variant == "unannotated signature" {
		annotations = nil
	}
	if variant == "other predicate" {
		annotations["dev.sigstore.bundle.predicateType"] = "https://slsa.dev/provenance/v1"
	}
	signature := repository.addJSON(t, ocispec.MediaTypeImageManifest, ocispec.Manifest{Versioned: specs.Versioned{SchemaVersion: 2}, ArtifactType: bundleArtifactType, Subject: &subject, Layers: []ocispec.Descriptor{bundle}, Annotations: annotations})
	repository.referrers = []ocispec.Descriptor{signature}
	if variant == "unsigned" {
		repository.referrers = nil
	}
	if variant == "tampered archive" {
		repository.blobs[archive.Digest.String()] = []byte("wrong")
	}
	return repository, "registry.example/cli/test@" + repository.root.Digest.String()
}

func TestCLIFetchBindsIndexPlatformArchiveAndSigningSubject(t *testing.T) {
	for _, variant := range []string{"success", "unannotated signature", "other predicate", "ambiguous", "wrong platform", "foreign signature", "unsigned", "tampered archive"} {
		t.Run(variant, func(t *testing.T) {
			repository, reference := cliFixture(t, variant)
			material, err := fetchCLI(t.Context(), repository, reference, "linux/arm64")
			if variant == "success" || variant == "unannotated signature" {
				if err != nil {
					t.Fatal(err)
				}
				if string(material.Archive) != "archive bytes" || len(material.Bundles) != 1 {
					t.Fatal("incomplete delivery material")
				}
			} else if err == nil {
				t.Fatal("invalid OCI material accepted")
			}
		})
	}
}

func TestDescriptorLimitsApplyBeforeFetch(t *testing.T) {
	repository, _ := cliFixture(t, "success")
	oversized := repository.root
	oversized.Size = maxMetadata + 1
	if _, err := fetchBounded(t.Context(), repository, oversized, maxMetadata); err == nil {
		t.Fatal("oversized OCI metadata accepted")
	}
	if _, err := FetchCLI(t.Context(), "registry.example/cli/test:latest", "linux/amd64"); err == nil {
		t.Fatal("mutable artifact accepted")
	}
}
