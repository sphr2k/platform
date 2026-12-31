package imageguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v07 is a file that platform v0.7 wrote. Nodes hold such files.
const v07 = `{"UID":"bootstrap","Generation":1,"Digest":"sha256:8a56fdeb55debf8f060da61bc8a4fb8566d228299db486c4df9875c948ceb62f","Spec":{"mode":"enforce","templates":{"github":{"sourceRepository":"org/source","sourceRef":"refs/heads/main","predicateType":"https://slsa.dev/provenance/v1","issuer":"https://token.actions.githubusercontent.com","trustRoot":"github","transparencyLog":"disabled","certificateTransparency":"disabled"},"key":{"publicKeyURL":"https://example.org/key.pem","spkiSHA256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","transparencyLog":"disabled","certificateTransparency":"disabled"}},"signers":{"app":{"extends":"github","repository":"org/ci","workflow":"release.yml","ref":"*","images":["ghcr.io/org/app"]},"vendor":{"extends":"key","images":["quay.io/vendor/*"]}},"unsigned":["docker.io/library/busybox"]}}`

func TestStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(v07), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	// The digest must not change between versions.
	same, err := New(s.Spec, 1)
	if err != nil || same.Revision != s.Revision {
		t.Fatal(same.Revision, err)
	}
	s.Spec.Mode = "audit"
	if s.Store(path) == nil {
		t.Fatal("stored a policy with a wrong digest")
	}
	if got, err := Load(path); err != nil || got.Revision != same.Revision {
		t.Fatal(got, err)
	}
	if s, err = New(s.Spec, 0); err != nil {
		t.Fatal(err)
	}
	if err = s.Store(path); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(path); err != nil || got.Revision != s.Revision || got.Spec.Mode != "audit" {
		t.Fatal(got, err)
	}
}

func TestDecode(t *testing.T) {
	policy := strings.Replace(v07, `"UID":"bootstrap",`, "", 1)
	for text, valid := range map[string]bool{policy: true, policy + "\n": true, "": false, policy + "{}": false, strings.Replace(policy, `"ref"`, `"reff"`, 1): false} {
		if err := Decode(strings.NewReader(text), new(Snapshot)); (err == nil) != valid {
			t.Error(valid, err)
		}
	}
}
