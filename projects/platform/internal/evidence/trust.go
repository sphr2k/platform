package evidence

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore/pkg/signature"
)

// TUF bootstrap metadata from cli/cli v2.108.0,
// pkg/cmd/attestation/verification/embed/tuf-repo.github.com/root.json.
// The TUF client rotates this initial root before loading current trust material.
//
//go:embed github-root.json
var githubRoot []byte

// Authority is a Sigstore instance that issues signing certificates.
type Authority string

const (
	GitHub   Authority = "github"
	Sigstore Authority = "sigstore"
)

// Trust loads the current trust root of an authority.
func (c Client) Trust(ctx context.Context, authority Authority) (root.TrustedMaterial, error) {
	opts := tuf.DefaultOptions().WithContext(ctx).WithCachePath(filepath.Join(c.Cache, "tuf"))
	switch authority {
	case Sigstore:
	case GitHub:
		opts = opts.WithCachePath(filepath.Join(c.Cache, "github")).WithRepositoryBaseURL("https://tuf-repo.github.com").WithRoot(githubRoot)
	default:
		return nil, TrustUnavailable.wrap(fmt.Errorf("unknown authority %q", authority))
	}
	if c.offline {
		opts = opts.WithForceCache()
	}
	if err := prepareRoots(opts, c.offline); err != nil {
		return nil, TrustUnavailable.wrap(err)
	}
	r, err := root.FetchTrustedRootWithOptions(opts)
	if err != nil {
		return nil, TrustUnavailable.wrap(err)
	}
	return r, nil
}

// Key loads a public key and requires the pinned SHA-256 of its SPKI.
func (c Client) Key(ctx context.Context, url, pin string) (signature.Verifier, error) {
	verifier, err := c.key(ctx, url, pin)
	if err != nil {
		return nil, TrustUnavailable.wrap(err)
	}
	return verifier, nil
}

func (c Client) key(ctx context.Context, url, pin string) (signature.Verifier, error) {
	if pin == "" {
		return nil, errors.New("missing SPKI pin")
	}
	path := filepath.Join(c.Cache, fmt.Sprintf("key-%x", sha256.Sum256([]byte(url+pin))))
	data, err := os.ReadFile(path)
	missing := os.IsNotExist(err)
	if missing && c.offline {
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
