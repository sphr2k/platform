package imageguard

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"

	api "github.com/sphr2k/platform/projects/platform/api/v1alpha1"
)

func TestAuditCache(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	s := Snapshot{Revision: Revision{UID: "uid", Generation: 2}, Spec: api.ImageGuardPolicySpec{Mode: "audit"}}
	p, err := Compile(s.Spec)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	s.Digest = fmt.Sprintf("sha256:%x", sha256.Sum256(b))
	if err := s.Store(path, Revision{}); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Snapshot){
		func(x *Snapshot) { x.Generation-- },
		func(x *Snapshot) { x.Digest = "wrong" },
		func(x *Snapshot) { x.Spec.Mode = "enforce" },
	} {
		bad := s
		change(&bad)
		if bad.Store(path, s.Revision) == nil {
			t.Fatal("accepted invalid replacement")
		}
		got, err := Load(path)
		if err != nil || got.Revision != s.Revision {
			t.Fatal(got, err)
		}
	}
}
