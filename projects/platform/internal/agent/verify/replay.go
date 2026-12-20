package verify

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
)

// CheckCached stores evidence, never a cached admission decision. Recheck the
// signature and the current signer constraints on every container start.
func (v Verifier) CheckCached(ctx context.Context, p imageguard.Policy, repo, digest string) (string, error) {
	if _, matched := p.Lookup(repo); !matched {
		return v.Check(ctx, p, repo, digest)
	}
	path := filepath.Join(v.Cache, fmt.Sprintf("proof-%x", sha256.Sum256([]byte(repo+"@"+digest))))
	if prior, err := readProof(path); err == nil {
		local := v
		local.offline = true
		local.transport = newEvidenceTransport(nil, prior, true)
		if verdict, e := local.Check(ctx, p, repo, digest); e == nil {
			return verdict, nil
		}
	}
	capture := newEvidenceTransport(nil, nil, false)
	v.transport = capture
	verdict, err := v.Check(ctx, p, repo, digest)
	if err != nil {
		return "", err
	}
	if err = writeProof(path, capture.snapshot()); err != nil {
		return "", err
	}
	return verdict, nil
}
func readProof(path string) (Evidence, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var e Evidence
	err = json.NewDecoder(io.LimitReader(f, 2*maxEvidenceBytes)).Decode(&e)
	return e, err
}
func writeProof(path string, e Evidence) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".proof-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(e)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
