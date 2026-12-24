package hostupdate

import (
	"regexp"
	"slices"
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

// The sphr2k/ci commits that build and approve the images. A host accepts only
// the commits its own agent knows, so a move needs a release that knows both.
const (
	ciRevision      = "6f17e2d88ee73be74aa3d239d5132a1cba8d11ab"
	clusterRevision = "6cc2a126ddbbaf34a9d8bb517759fcce0ea971bc"
	podmanRevision  = "81de8513a6629bbd5a1fe2424949d7372233b0bc"
)

const workflowRoot = "sphr2k/ci/.github/workflows/platform-kairos-"

func MatchApproval(build, signer Evidence, p Approval) (Release, error) {
	return matchApproval(build, signer, p, clusterHosts)
}

func matchApproval(build, signer Evidence, p Approval, host profile) (Release, error) {
	if !host.owns(build.Image) {
		return Release{}, blocked
	}

	if build.PredicateType != "https://slsa.dev/provenance/v1" ||
		signer.PredicateType != "https://github.com/sphr2k/ci/blob/main/docs/evidence.md#platform-kairos-approval-v1" ||
		build.Image != signer.Image ||
		build.Workflow != workflowRoot+"release.yml" || !slices.Contains(host.revisions, build.Revision) ||
		signer.Workflow != workflowRoot+"approve.yml" || signer.Revision != build.Revision {
		return Release{}, blocked
	}
	channel, variant := "k3s", "generic"
	if strings.Contains(build.Image, "-rpi4@") {
		variant = "rpi4"
	}
	if host.variant != "" {
		channel, variant = host.variant, host.variant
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
