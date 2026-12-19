package hostrecovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type Request struct {
	Reference       string `json:"reference"`
	TargetReference string `json:"targetReference"`
	Platform        string `json:"platform"`
	Binary          string `json:"binary"`
	ExpectedSHA256  string `json:"expectedSHA256"`
	Trust           Trust  `json:"trust"`
}

type Executable struct {
	Bytes   []byte
	SHA256  string
	Request Request
}

type Resolver struct {
	CacheDir    string
	Verifier    Verifier
	fetch       func(context.Context, string, string) (CLIMaterial, error)
	trustedRoot func(context.Context) ([]byte, error)
}

type cacheRecord struct {
	Schema     int                `json:"schema"`
	Request    Request            `json:"request"`
	Descriptor ocispec.Descriptor `json:"descriptor"`
	Bundles    int                `json:"bundles"`
}

func (request Request) Validate() error {
	if !ValidReference(request.Reference) || !ValidReference(request.TargetReference) || (request.Platform != "linux/amd64" && request.Platform != "linux/arm64") || request.Binary == "" || filepath.Base(request.Binary) != request.Binary || request.Binary == "." || strings.ContainsAny(request.Binary, "\\\x00\r\n") {
		return errors.New("invalid recovery target or delivery reference")
	}
	if len(request.ExpectedSHA256) != 64 || strings.ToLower(request.ExpectedSHA256) != request.ExpectedSHA256 {
		return errors.New("reviewed recovery executable SHA256 is required")
	}
	if _, err := hex.DecodeString(request.ExpectedSHA256); err != nil {
		return err
	}
	return request.Trust.Validate()
}

func cacheKey(request Request) string {
	data, _ := json.Marshal(request)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Resolve revalidates cached signatures and all content bindings on every use.
// Corrupt existing material fails explicitly, without a registry fallback.
func (resolver Resolver) Resolve(ctx context.Context, request Request) (Executable, error) {
	if err := request.Validate(); err != nil {
		return Executable{}, err
	}
	if resolver.CacheDir == "" || !filepath.IsAbs(resolver.CacheDir) {
		return Executable{}, errors.New("absolute operator recovery cache directory required")
	}
	directory := filepath.Join(resolver.CacheDir, cacheKey(request))
	if _, err := os.Lstat(directory); err == nil {
		return resolver.load(ctx, directory, request)
	} else if !errors.Is(err, os.ErrNotExist) {
		return Executable{}, err
	}
	fetch := resolver.fetch
	if fetch == nil {
		fetch = FetchCLI
	}
	material, err := fetch(ctx, request.Reference, request.Platform)
	if err != nil {
		return Executable{}, err
	}
	loadRoot := resolver.trustedRoot
	if loadRoot == nil {
		loadRoot = func(ctx context.Context) ([]byte, error) { return loadAuthenticatedRoot(ctx, resolver.Verifier.Cosign) }
	}
	root, err := loadRoot(ctx)
	if err != nil {
		return Executable{}, err
	}
	executable, err := resolver.validate(ctx, request, material, root)
	if err != nil {
		return Executable{}, err
	}
	if err = os.MkdirAll(resolver.CacheDir, 0700); err != nil {
		return Executable{}, err
	}
	info, err := os.Lstat(resolver.CacheDir)
	if err != nil {
		return Executable{}, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
		return Executable{}, errors.New("unsafe operator recovery cache directory")
	}
	temporary, err := os.MkdirTemp(resolver.CacheDir, ".recovery-*")
	if err != nil {
		return Executable{}, err
	}
	defer os.RemoveAll(temporary)
	record := cacheRecord{Schema: 1, Request: request, Descriptor: material.Descriptor, Bundles: len(material.Bundles)}
	metadata, err := json.Marshal(record)
	if err != nil {
		return Executable{}, err
	}
	files := map[string][]byte{"record.json": metadata, "index.json": material.Index, "platform.json": material.Manifest, "archive.tar.gz": material.Archive, "trusted-root.json": root}
	for index, bundle := range material.Bundles {
		files[fmt.Sprintf("bundle-%d.json", index)] = bundle
	}
	for name, data := range files {
		if err = writeCacheFile(filepath.Join(temporary, name), data); err != nil {
			return Executable{}, err
		}
	}
	if err = syncDirectory(temporary); err != nil {
		return Executable{}, err
	}
	if err = os.Rename(temporary, directory); err != nil {
		if _, existing := os.Lstat(directory); existing == nil {
			return resolver.load(ctx, directory, request)
		}
		return Executable{}, err
	}
	if err = syncDirectory(resolver.CacheDir); err != nil {
		return Executable{}, err
	}
	return executable, nil
}

func (resolver Resolver) validate(ctx context.Context, request Request, material CLIMaterial, root []byte) (Executable, error) {
	result := Executable{Request: request}
	if material.Reference != request.Reference || material.Platform != request.Platform {
		return result, errors.New("cached recovery request binding mismatch")
	}
	if err := resolver.Verifier.Verify(ctx, material.SignedIndex, request.Trust, root); err != nil {
		return result, err
	}
	if err := validateDelivery(material); err != nil {
		return result, err
	}
	executable, hash, err := ExtractExecutable(material.Archive, request.Binary, request.Platform)
	if err != nil {
		return result, err
	}
	if hash != request.ExpectedSHA256 {
		return result, errors.New("delivery executable does not match reviewed installer image")
	}
	result.Bytes = executable
	result.SHA256 = hash
	return result, nil
}

func validateDelivery(material CLIMaterial) error {
	if material.Descriptor.MediaType != ocispec.MediaTypeImageIndex {
		return errors.New("recovery root is not a platform index")
	}
	var index ocispec.Index
	if err := json.Unmarshal(material.Index, &index); err != nil {
		return err
	}
	selected := []ocispec.Descriptor{}
	for _, descriptor := range index.Manifests {
		p := descriptor.Platform
		if p != nil && p.OS+"/"+p.Architecture == material.Platform && (p.Variant == "" || (material.Platform == "linux/arm64" && p.Variant == "v8")) {
			selected = append(selected, descriptor)
		}
	}
	if index.SchemaVersion != 2 || len(selected) != 1 || selected[0].MediaType != ocispec.MediaTypeImageManifest || !matchesDescriptor(material.Manifest, selected[0]) {
		return errors.New("cached recovery platform binding mismatch")
	}
	var manifest ocispec.Manifest
	if err := json.Unmarshal(material.Manifest, &manifest); err != nil {
		return err
	}
	if manifest.SchemaVersion != 2 || manifest.ArtifactType != cliArtifactType || len(manifest.Layers) != 1 || manifest.Layers[0].MediaType != "application/gzip" || !matchesDescriptor(material.Archive, manifest.Layers[0]) {
		return errors.New("cached recovery archive binding mismatch")
	}
	return nil
}

func matchesDescriptor(data []byte, descriptor ocispec.Descriptor) bool {
	sum := sha256.Sum256(data)
	return descriptor.Size == int64(len(data)) && descriptor.Digest.String() == "sha256:"+hex.EncodeToString(sum[:])
}

func (resolver Resolver) load(ctx context.Context, directory string, request Request) (Executable, error) {
	info, err := os.Lstat(directory)
	if err != nil {
		return Executable{}, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
		return Executable{}, errors.New("unsafe recovery cache entry")
	}
	raw, err := readCacheFile(filepath.Join(directory, "record.json"), 64<<10)
	if err != nil {
		return Executable{}, err
	}
	var record cacheRecord
	if err = json.Unmarshal(raw, &record); err != nil {
		return Executable{}, err
	}
	if record.Schema != 1 || record.Request != request || record.Bundles < 1 || record.Bundles > 64 {
		return Executable{}, errors.New("recovery cache identity mismatch")
	}
	material := CLIMaterial{SignedIndex: SignedIndex{Reference: request.Reference, Descriptor: record.Descriptor}, Platform: request.Platform}
	if material.Index, err = readCacheFile(filepath.Join(directory, "index.json"), maxMetadata); err != nil {
		return Executable{}, err
	}
	if material.Manifest, err = readCacheFile(filepath.Join(directory, "platform.json"), maxMetadata); err != nil {
		return Executable{}, err
	}
	if material.Archive, err = readCacheFile(filepath.Join(directory, "archive.tar.gz"), maxArchive); err != nil {
		return Executable{}, err
	}
	for index := 0; index < record.Bundles; index++ {
		bundle, err := readCacheFile(filepath.Join(directory, fmt.Sprintf("bundle-%d.json", index)), maxMetadata)
		if err != nil {
			return Executable{}, err
		}
		material.Bundles = append(material.Bundles, bundle)
	}
	root, err := readCacheFile(filepath.Join(directory, "trusted-root.json"), maxMetadata)
	if err != nil {
		return Executable{}, err
	}
	return resolver.validate(ctx, request, material, root)
}

func readCacheFile(path string, limit int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > limit || before.Mode().Perm()&0022 != 0 {
		return nil, errors.New("unsafe or oversized recovery cache file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, after) {
		return nil, errors.New("recovery cache file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("recovery cache exceeds content limit")
	}
	return data, nil
}

func writeCacheFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err = file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}
func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func loadAuthenticatedRoot(ctx context.Context, cosign string) ([]byte, error) {
	if cosign == "" {
		cosign = "cosign"
	}
	if err := exec.CommandContext(ctx, cosign, "initialize").Run(); err != nil {
		return nil, fmt.Errorf("initialize authenticated Sigstore TUF trust: %w", err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	return readCacheFile(filepath.Join(home, ".sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json"), maxMetadata)
}
