package hostrecovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestVerifierRequiresPinnedClaimsAndTransparency(t *testing.T) {
	repository, reference := cliFixture(t, "success")
	material, err := fetchCLI(t.Context(), repository, reference, "linux/arm64")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	verifier := Verifier{run: func(_ context.Context, _ string, args []string) error {
		calls++
		for _, argument := range []string{"verify-blob-attestation", "--trusted-root", "--certificate-oidc-issuer", "--certificate-identity", "--digest", "sha256", signingPredicate, "--check-claims=true", "--insecure-ignore-tlog=false", "--insecure-ignore-sct=false"} {
			if !slices.Contains(args, argument) {
				t.Fatalf("missing verification constraint %s", argument)
			}
		}
		return nil
	}}
	trust := Trust{Issuer: "https://agent.buildkite.com", Identity: "https://buildkite.com/sphr2k/homelab-platform-components"}
	if err = verifier.Verify(t.Context(), material.SignedIndex, trust, []byte("trusted root")); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatal("signature was not checked")
	}
	material.Index = append(material.Index, 1)
	if err = verifier.Verify(t.Context(), material.SignedIndex, trust, []byte("trusted root")); err == nil || calls != 1 {
		t.Fatal("changed index reached verifier")
	}
}

func TestVerifierDoesNotAcceptRejectedSignatures(t *testing.T) {
	repository, reference := cliFixture(t, "success")
	material, err := fetchCLI(t.Context(), repository, reference, "linux/arm64")
	if err != nil {
		t.Fatal(err)
	}
	verifier := Verifier{run: func(context.Context, string, []string) error { return errors.New("wrong issuer or identity") }}
	if err = verifier.Verify(t.Context(), material.SignedIndex, Trust{Issuer: "https://issuer.example", Identity: "https://identity.example"}, []byte("root")); err == nil {
		t.Fatal("untrusted signer accepted")
	}
}

func TestPublicPublishedCLIProof(t *testing.T) {
	if os.Getenv("HOMELAB_RECOVERY_PUBLIC_PROOF") != "1" {
		t.Skip("explicit public-registry proof")
	}
	reference := "ghcr.io/sphr2k/cli/homelabctl@sha256:80af930ed39e74e41e2d4c502d2cb002293688fc917034c4400043c74a86e681"
	material, err := FetchCLI(t.Context(), reference, "linux/arm64")
	if err != nil {
		t.Fatal(err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.ReadFile(filepath.Join(home, ".sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	verifier := Verifier{Cosign: os.Getenv("HOMELAB_RECOVERY_COSIGN")}
	trust := Trust{Issuer: "https://agent.buildkite.com", Identity: "https://buildkite.com/sphr2k/homelab-platform-components"}
	if err = verifier.Verify(t.Context(), material.SignedIndex, trust, root); err != nil {
		t.Fatal(err)
	}
	if _, hash, err := ExtractExecutable(material.Archive, "homelabctl", "linux/arm64"); err != nil || len(hash) != 64 {
		t.Fatalf("extract published executable: %s %v", hash, err)
	}
	_, hash, err := ExtractExecutable(material.Archive, "homelabctl", "linux/arm64")
	if err != nil {
		t.Fatal(err)
	}
	// The target below is a synthetic reviewed pair identity; this proof checks
	// cache/signature behavior, not HPC image/archive publication acceptance.
	request := Request{Reference: reference, TargetReference: "registry.example/reviewed-image@sha256:" + strings.Repeat("a", 64), Platform: "linux/arm64", Binary: "homelabctl", ExpectedSHA256: hash, Trust: trust}
	resolver := Resolver{CacheDir: t.TempDir(), Verifier: verifier, fetch: func(context.Context, string, string) (CLIMaterial, error) { return material, nil }, trustedRoot: func(context.Context) ([]byte, error) { return root, nil }}
	if _, err = resolver.Resolve(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	resolver.fetch = func(context.Context, string, string) (CLIMaterial, error) {
		t.Fatal("real cached recovery contacted registry")
		return CLIMaterial{}, nil
	}
	resolver.trustedRoot = func(context.Context) ([]byte, error) {
		t.Fatal("real cached recovery refreshed trust")
		return nil, nil
	}
	if _, err = resolver.Resolve(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	trust.Identity = "https://buildkite.com/sphr2k/wrong-pipeline"
	if err = verifier.Verify(t.Context(), material.SignedIndex, trust, root); err == nil {
		t.Fatal("wrong real signer accepted")
	}
}
