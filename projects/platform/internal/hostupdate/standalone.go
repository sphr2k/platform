package hostupdate

import (
	"regexp"
	"strings"
)

// profile names the evidence that one kind of host image needs. The zero
// variant stands for the cluster images.
type profile struct {
	variant, arch string
	revisions     []string
}

var (
	clusterHosts = profile{revisions: []string{ciRevision, clusterRevision}}
	edgeHost     = profile{"edge", "amd64", []string{ciRevision, clusterRevision}}
	podmanHost   = profile{"podman", "arm64", []string{ciRevision, podmanRevision}}
)

var standaloneImage = regexp.MustCompile(`^ghcr\.io/sphr2k/platform/kairos-(edge|podman)@sha256:[0-9a-f]{64}$`)

func (p profile) repo() string { return "ghcr.io/sphr2k/platform/kairos-" + p.variant }

// owns reports whether ref is a pinned image of this kind of host.
func (p profile) owns(ref string) bool {
	if p.variant == "" {
		return image.MatchString(ref)
	}
	return standaloneImage.MatchString(ref) && strings.HasPrefix(ref, p.repo()+"@")
}

// standalone returns the kind of host outside the cluster that ref belongs to.
func standalone(ref string) (profile, bool) {
	for _, p := range []profile{edgeHost, podmanHost} {
		if p.owns(ref) {
			return p, true
		}
	}
	return profile{}, false
}
