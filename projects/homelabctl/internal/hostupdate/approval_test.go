package hostupdate

import (
	"strings"
	"testing"
)

func TestApprovalBinding(t *testing.T) {
	for _, variant := range []string{"generic", "rpi4"} {
		name := "ghcr.io/sphr2k/platform/kairos-k3s"
		if variant == "rpi4" {
			name += "-rpi4"
		}
		ref := name + "@sha256:" + strings.Repeat("a", 64)
		build := Evidence{ref, workflowRoot + "release.yml", "6cb7aab24ea3315227292527f102932b284f2961", strings.Repeat("b", 40), "12", "2", "https://slsa.dev/provenance/v1"}
		signer := Evidence{ref, workflowRoot + "approve.yml", "0010d55d94889d21cd67844c72f537513688aa07", strings.Repeat("c", 40), "15", "1", "https://github.com/sphr2k/ci/blob/main/docs/evidence.md#platform-kairos-approval-v1"}
		p := Approval{"k3s", variant, "https://github.com/sphr2k/platform/actions/runs/15", build.Source, "12", "2", 3}
		if got, err := MatchApproval(build, signer, p); err != nil || got != (Release{ref, 3, build.Source, signer.Run}) {
			t.Fatal(got, err)
		}
		for _, field := range []*string{&build.PredicateType, &signer.PredicateType, &build.Image, &build.Workflow, &build.Revision, &build.Source, &build.Run, &build.Attempt, &signer.Image, &signer.Workflow, &signer.Revision, &signer.Run, &signer.Attempt, &p.Channel, &p.Variant, &p.ApprovalRun, &p.Source, &p.Run, &p.Attempt} {
			saved := *field
			*field = saved + "0"
			if _, err := MatchApproval(build, signer, p); err == nil {
				t.Fatalf("accepted modified %q", saved)
			}
			*field = saved
		}
		p.Sequence = 0
		if _, err := MatchApproval(build, signer, p); err == nil {
			t.Fatal("zero sequence")
		}
	}
}
