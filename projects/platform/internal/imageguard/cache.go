package imageguard

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	api "github.com/sphr2k/platform/projects/platform/api/v1alpha1"
)

type Revision struct {
	UID        string
	Generation int64
	Digest     string
}
type Snapshot struct {
	Revision
	Spec api.ImageGuardPolicySpec
}

// Validate recomputes the compiled policy digest at the host boundary.
func (s Snapshot) Validate() error {
	if s.UID == "" || s.Generation < 1 || (s.Spec.Mode != "audit" && s.Spec.Mode != "enforce") {
		return errors.New("expected an identified image policy")
	}
	p, err := Compile(s.Spec)
	if err != nil {
		return err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if fmt.Sprintf("sha256:%x", sha256.Sum256(data)) != s.Digest {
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

// Store replaces only a complete policy snapshot. The caller serializes writes.
func (s Snapshot) Store(path string, previous Revision) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if s.Revision == previous {
		return nil
	}
	if s.UID == previous.UID && s.Generation <= previous.Generation {
		return errors.New("stale or conflicting image policy")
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
