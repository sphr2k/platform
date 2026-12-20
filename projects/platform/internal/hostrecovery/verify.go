package hostrecovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type Trust struct {
	Issuer   string `json:"issuer" yaml:"issuer"`
	Identity string `json:"identity" yaml:"identity"`
}

func (trust Trust) Validate() error {
	for _, value := range []string{trust.Issuer, trust.Identity} {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || strings.ContainsAny(value, "\r\n\x00") {
			return errors.New("recovery requires exact HTTPS keyless issuer and identity")
		}
	}
	return nil
}

type Verifier struct {
	Cosign string
	run    func(context.Context, string, []string) error
}

// Verify checks the pinned index's DSSE claim, Fulcio issuer/identity, certificate
// transparency and Rekor inclusion using the supplied authenticated TUF root.
// All inputs are local; verified cached material needs no registry connection.
func (verifier Verifier) Verify(ctx context.Context, material SignedIndex, trust Trust, trustedRoot []byte) error {
	if err := trust.Validate(); err != nil {
		return err
	}
	if !ValidReference(material.Reference) || len(material.Index) == 0 || len(material.Index) > maxMetadata || len(material.Bundles) == 0 || len(material.Bundles) > 64 || len(trustedRoot) == 0 || len(trustedRoot) > maxMetadata {
		return errors.New("incomplete recovery signature material")
	}
	sum := sha256.Sum256(material.Index)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if !strings.HasSuffix(material.Reference, "@"+digest) || material.Descriptor.Digest.String() != digest || material.Descriptor.Size != int64(len(material.Index)) {
		return errors.New("recovery signature index binding mismatch")
	}
	directory, err := os.MkdirTemp("", "homelabctl-recovery-verify-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	rootPath := filepath.Join(directory, "trusted-root.json")
	if err = os.WriteFile(rootPath, trustedRoot, 0600); err != nil {
		return err
	}
	cosign := verifier.Cosign
	if cosign == "" {
		cosign = "cosign"
	}
	run := verifier.run
	if run == nil {
		run = func(ctx context.Context, executable string, args []string) error {
			command := exec.CommandContext(ctx, executable, args...)
			if err := command.Run(); err != nil {
				return fmt.Errorf("Cosign recovery verification failed: %w", err)
			}
			return nil
		}
	}
	failures := []error{}
	for _, bundle := range material.Bundles {
		if len(bundle) == 0 || len(bundle) > maxMetadata {
			return errors.New("invalid recovery signing bundle")
		}
		bundlePath := filepath.Join(directory, "bundle.json")
		if err = os.WriteFile(bundlePath, bundle, 0600); err != nil {
			return err
		}
		args := []string{"verify-blob-attestation", "--bundle", bundlePath, "--trusted-root", rootPath, "--certificate-oidc-issuer", trust.Issuer, "--certificate-identity", trust.Identity, "--digest", strings.TrimPrefix(digest, "sha256:"), "--digestAlg", "sha256", "--type", signingPredicate, "--check-claims=true", "--insecure-ignore-tlog=false", "--insecure-ignore-sct=false"}
		if err = run(ctx, cosign, args); err == nil {
			return nil
		}
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}
