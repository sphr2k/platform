package imageguard

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Revision identifies a policy by the digest of its compiled form. Generation
// is the Kubernetes generation, or zero on a host without Kubernetes.
type Revision struct {
	Generation int64
	Digest     string
}

// Snapshot is the policy file on the host.
type Snapshot struct {
	// UID has no meaning anymore. Agents up to v0.7 refuse a file without it,
	// and existing Kairos images start such an agent on every boot.
	UID string
	Revision
	Spec Spec
}

// New compiles the policy and computes its digest.
func New(spec Spec, generation int64) (Snapshot, error) {
	digest, err := compiledDigest(spec)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{UID: "policy", Revision: Revision{Generation: generation, Digest: digest}, Spec: spec}, nil
}

func compiledDigest(spec Spec) (string, error) {
	p, err := Compile(spec)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(data)), nil
}

// Validate recomputes the compiled policy digest at the host boundary.
func (s Snapshot) Validate() error {
	got, err := compiledDigest(s.Spec)
	if err != nil {
		return err
	}
	if got != s.Digest {
		return errors.New("policy digest mismatch")
	}
	return nil
}

func Load(path string) (Snapshot, error) {
	var s Snapshot
	b, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	if err = json.Unmarshal(b, &s); err != nil {
		return Snapshot{}, err
	}
	if err = s.Validate(); err != nil {
		return Snapshot{}, err
	}
	return s, nil
}

// Store atomically replaces the active policy. Each host has one writer.
func (s Snapshot) Store(path string) error {
	if err := s.Validate(); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".imageguard-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(s)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
