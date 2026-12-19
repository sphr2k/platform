package hostrecovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func cacheFixture(t *testing.T) (Resolver, Request, *int, *int) {
	t.Helper()
	repository, reference := cliFixture(t, "executable")
	material, err := fetchCLI(t.Context(), repository, reference, "linux/arm64")
	if err != nil {
		t.Fatal(err)
	}
	_, hash, err := ExtractExecutable(material.Archive, "agent", "linux/arm64")
	if err != nil {
		t.Fatal(err)
	}
	request := Request{Reference: reference, TargetReference: "registry.example/image@sha256:" + strings.Repeat("a", 64), Platform: "linux/arm64", Binary: "agent", ExpectedSHA256: hash, Trust: Trust{Issuer: "https://issuer.example", Identity: "https://publisher.example/pipeline"}}
	downloads, verifications := new(int), new(int)
	resolver := Resolver{CacheDir: t.TempDir(), fetch: func(context.Context, string, string) (CLIMaterial, error) { *downloads++; return material, nil }, trustedRoot: func(context.Context) ([]byte, error) { return []byte("authenticated root"), nil }, Verifier: Verifier{run: func(context.Context, string, []string) error { *verifications++; return nil }}}
	return resolver, request, downloads, verifications
}

func TestCachedRecoveryReverifiesWithoutRegistryOrTrustRefresh(t *testing.T) {
	resolver, request, downloads, verifications := cacheFixture(t)
	first, err := resolver.Resolve(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	resolver.fetch = func(context.Context, string, string) (CLIMaterial, error) {
		t.Fatal("offline recovery contacted registry")
		return CLIMaterial{}, errors.New("offline")
	}
	resolver.trustedRoot = func(context.Context) ([]byte, error) {
		t.Fatal("offline recovery refreshed TUF")
		return nil, errors.New("offline")
	}
	second, err := resolver.Resolve(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if first.SHA256 != second.SHA256 || first.SHA256 != request.ExpectedSHA256 || *downloads != 1 || *verifications != 2 {
		t.Fatal("cache bypassed signature/target checks or fetched replacement")
	}
	resolver.Verifier.run = func(context.Context, string, []string) error { return errors.New("publisher no longer accepted") }
	if _, err = resolver.Resolve(t.Context(), request); err == nil {
		t.Fatal("cache bypassed failed signature verification")
	}
}

func TestCorruptRecoveryCacheFailsWithoutReplacement(t *testing.T) {
	for _, file := range []string{"index.json", "platform.json", "archive.tar.gz", "record.json"} {
		t.Run(file, func(t *testing.T) {
			resolver, request, downloads, _ := cacheFixture(t)
			if _, err := resolver.Resolve(t.Context(), request); err != nil {
				t.Fatal(err)
			}
			entry := filepath.Join(resolver.CacheDir, cacheKey(request), file)
			if err := os.WriteFile(entry, []byte("corrupt"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := resolver.Resolve(t.Context(), request); err == nil {
				t.Fatal("corrupt cached material accepted")
			}
			if *downloads != 1 {
				t.Fatal("cache corruption silently fetched replacement")
			}
		})
	}
}

func TestRecoveryRejectsDifferentReviewedExecutableBeforeCaching(t *testing.T) {
	resolver, request, _, _ := cacheFixture(t)
	request.ExpectedSHA256 = strings.Repeat("d", 64)
	if _, err := resolver.Resolve(t.Context(), request); err == nil {
		t.Fatal("CLI bytes differ from reviewed image but were accepted")
	}
	if _, err := os.Stat(filepath.Join(resolver.CacheDir, cacheKey(request))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rejected material entered the recovery cache")
	}
}

func TestRecoveryCacheRejectsSymlinkedContent(t *testing.T) {
	resolver, request, _, _ := cacheFixture(t)
	if _, err := resolver.Resolve(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(resolver.CacheDir, cacheKey(request), "archive.tar.gz")
	moved := filepath.Join(t.TempDir(), "archive.tar.gz")
	if err := os.Rename(entry, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, entry); err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.Resolve(t.Context(), request); err == nil {
		t.Fatal("symlinked cache file accepted")
	}
}
