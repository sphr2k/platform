package hostupdate

import (
	"regexp"
	"strings"
)

// Evidence contains authenticated claims only. The registry verifier must
// check the signature, issuer, subject, repository, ref and pinned reusable
// workflow before constructing each value. MatchApproval does no cryptography.
type Evidence struct {
	Image, Workflow, Revision, Source, Run, Attempt, PredicateType string
}

type Approval struct {
	Channel, Variant, ApprovalRun, Source, Run, Attempt string
	Sequence                                            uint64
}

var (
	commitID = regexp.MustCompile("^[0-9a-f]{40}$")
	positive = regexp.MustCompile("^[1-9][0-9]*$")
)

// ciRevision is the sphr2k/ci commit that builds and approves every Kairos image.
const ciRevision = "6cc2a126ddbbaf34a9d8bb517759fcce0ea971bc"
const workflowRoot = "sphr2k/ci/.github/workflows/platform-kairos-"

func MatchApproval(build, signer Evidence, p Approval) (Release, error) {
	return matchApproval(build, signer, p, false)
}

func matchApproval(build, signer Evidence, p Approval, edge bool) (Release, error) {
	channel := "k3s"
	if edge {
		channel = "edge"
	}
	if edge && !edgeImage.MatchString(build.Image) || !edge && !image.MatchString(build.Image) {
		return Release{}, blocked
	}

	if build.PredicateType != "https://slsa.dev/provenance/v1" ||
		signer.PredicateType != "https://github.com/sphr2k/ci/blob/main/docs/evidence.md#platform-kairos-approval-v1" ||
		build.Image != signer.Image ||
		build.Workflow != workflowRoot+"release.yml" || build.Revision != ciRevision ||
		signer.Workflow != workflowRoot+"approve.yml" || signer.Revision != ciRevision {
		return Release{}, blocked
	}
	variant := "generic"
	if strings.Contains(build.Image, "-rpi4@") {
		variant = "rpi4"
	}
	if edge {
		variant = "edge"
	}
	if !commitID.MatchString(build.Source) || !positive.MatchString(build.Run) || !positive.MatchString(build.Attempt) ||
		!positive.MatchString(signer.Run) || signer.Attempt != "1" ||
		p.Channel != channel || p.Variant != variant || p.Sequence == 0 ||
		p.ApprovalRun != "https://github.com/sphr2k/platform/actions/runs/"+signer.Run ||
		p.Source != build.Source || p.Run != build.Run || p.Attempt != build.Attempt {
		return Release{}, blocked
	}
	return Release{Image: build.Image, Sequence: p.Sequence, Source: build.Source, ApprovalRun: signer.Run}, nil
}
