package hostupdate

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestVerifiedClaims(t *testing.T) {
	name := "ghcr.io/sphr2k/platform/kairos-k3s"
	digest := strings.Repeat("b", 64)
	ref := name + "@sha256:" + digest
	source := strings.Repeat("a", 40)
	run := func(tool string, args ...string) ([]byte, error) {
		flags := strings.Join(args, " ")
		for _, required := range []string{"--deny-self-hosted-runners", "--source-ref refs/heads/main", "--repo sphr2k/platform", "--cert-oidc-issuer https://token.actions.githubusercontent.com", "--signer-digest ", "--signer-workflow " + workflowRoot} {
			if tool != "gh" || !strings.Contains(flags, required) {
				t.Fatal(flags)
			}
		}
		return []byte(fmt.Sprintf(`[{"verificationResult":{"signature":{"certificate":{"sourceRepositoryDigest":"%s","runInvocationURI":"https://github.com/sphr2k/platform/actions/runs/12/attempts/2"}},"statement":{"subject":[{"name":"%s","digest":{"sha256":"%s"}}],"predicateType":"https://slsa.dev/provenance/v1"}}}]`, source, name, digest)), nil
	}
	builds, err := check(run, "release", "6cb7aab24ea3315227292527f102932b284f2961", "https://slsa.dev/provenance/v1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = selectRelease(ref, builds, nil); err == nil {
		t.Fatal("build alone authorized")
	}
	signer := Evidence{ref, workflowRoot + "approve.yml", "0010d55d94889d21cd67844c72f537513688aa07", source, "15", "1", "https://github.com/sphr2k/ci/blob/main/docs/evidence.md#platform-kairos-approval-v1"}
	p := json.RawMessage(fmt.Sprintf(`{"channel":"k3s","variant":"generic","approvalRun":"https://github.com/sphr2k/platform/actions/runs/15","source":"%s","run":"12","attempt":"2","sequence":5}`, source))
	approvals := []claim{{signer, p}}
	if got, err := selectRelease(ref, builds, approvals); err != nil || got.Sequence != 5 {
		t.Fatal(got, err)
	}
	if _, err = selectRelease(ref+"0", builds, approvals); err == nil {
		t.Fatal("wrong target")
	}
}

func TestCorruptManifest(t *testing.T) {
	err := collect(t.TempDir(), "ghcr.io/sphr2k/platform/kairos-k3s@sha256:"+strings.Repeat("a", 64), func(string, ...string) ([]byte, error) { return []byte("bad"), nil })
	if err != blocked {
		t.Fatal(err)
	}
}
