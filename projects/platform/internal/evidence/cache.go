package evidence

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Cached runs check on the evidence stored for the image. If that fails, it
// runs check again on the registry and stores what it read. It never stores a
// decision: check verifies signature and signer on every call.
func (c Client) Cached(ref string, check func(Client) error) error {
	path := filepath.Join(c.Cache, fmt.Sprintf("proof-%x", sha256.Sum256([]byte(ref))))
	if prior, err := readProof(path); err == nil {
		local := c
		local.offline = true
		local.Transport = newEvidenceTransport(nil, prior, true)
		if check(local) == nil {
			return nil
		}
	}
	capture := newEvidenceTransport(c.Transport, nil, false)
	c.Transport = capture
	if err := check(c); err != nil {
		return err
	}
	return writeProof(path, capture.snapshot())
}

func readProof(path string) (responses, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var e responses
	err = json.NewDecoder(io.LimitReader(f, 2*maxEvidenceBytes)).Decode(&e)
	return e, err
}

func writeProof(path string, e responses) error {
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
