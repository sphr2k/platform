package hostupdate

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const bundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"

var invocation = regexp.MustCompile(`^https://github\.com/sphr2k/platform/actions/runs/([1-9][0-9]*)/attempts/([1-9][0-9]*)$`)

type descriptor struct{ Digest, MediaType string }
type verified struct {
	VerificationResult struct {
		Signature struct {
			Certificate struct{ SourceRepositoryDigest, RunInvocationURI string }
		}
		Statement struct {
			Subject []struct {
				Name   string
				Digest struct{ SHA256 string }
			}
			PredicateType string
			Predicate     json.RawMessage
		}
	}
}

type runner func(string, ...string) ([]byte, error)

// Verify uses anonymous registry access and an isolated CLI configuration.
// The host supplies trusted gh and oras executables on its system PATH.
func Verify(ctx context.Context, ref string) (Release, error) {
	if !image.MatchString(ref) {
		return Release{}, blocked
	}
	return verifyProfile(ctx, ref, false)
}

func verifyProfile(ctx context.Context, ref string, edge bool) (Release, error) {
	dir, err := os.MkdirTemp("", "kairos-evidence-")
	if err != nil {
		return Release{}, err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	run := func(tool string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, tool, args...)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "GH_CONFIG_DIR=" + filepath.Join(dir, "gh"), "DOCKER_CONFIG=" + filepath.Join(dir, "docker"), "GH_NO_UPDATE_NOTIFIER=1"}
		return cmd.Output()
	}
	if err = collect(dir, ref, run); err != nil {
		return Release{}, err
	}
	buildPin, signPin := "6cb7aab24ea3315227292527f102932b284f2961", "0010d55d94889d21cd67844c72f537513688aa07"
	if edge {
		raw, e := os.ReadFile(filepath.Join(dir, "manifest.json"))
		if e != nil || !edgeIndex(raw) {
			return Release{}, blocked
		}
		buildPin, signPin = edgePin, edgePin
	}
	builds, err := check(run, "release", buildPin, "https://slsa.dev/provenance/v1")
	if err != nil {
		return Release{}, fmt.Errorf("build evidence: %w", err)
	}
	approvals, err := check(run, "approve", signPin, "https://github.com/sphr2k/ci/blob/main/docs/evidence.md#platform-kairos-approval-v1")
	if err != nil {
		return Release{}, fmt.Errorf("approval evidence: %w", err)
	}
	return selectProfile(ref, builds, approvals, edge)
}

func collect(dir, ref string, run runner) error {
	repo, digest, _ := strings.Cut(ref, "@")
	fetch := func(kind, id string) ([]byte, error) {
		if !strings.HasPrefix(id, "sha256:") || !hash.MatchString(strings.TrimPrefix(id, "sha256:")) {
			return nil, blocked
		}
		b, err := run("oras", kind, "fetch", "--output", "-", repo+"@"+id)
		if err != nil {
			return nil, err
		}
		if fmt.Sprintf("sha256:%x", sha256.Sum256(b)) != id {
			return nil, blocked
		}
		return b, nil
	}
	manifest, err := fetch("manifest", digest)
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0600); err != nil {
		return err
	}
	data, err := run("oras", "discover", "--depth", "1", "--format", "json", "--artifact-type", bundleType, ref)
	if err != nil {
		return err
	}
	var refs struct {
		Digest    string
		Referrers []descriptor
	}
	if json.Unmarshal(data, &refs) != nil || refs.Digest != digest || len(refs.Referrers) == 0 || len(refs.Referrers) > 64 {
		return blocked
	}
	f, err := os.OpenFile(filepath.Join(dir, "bundles.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, r := range refs.Referrers {
		raw, err := fetch("manifest", r.Digest)
		if err != nil {
			return err
		}
		var m struct {
			Subject      descriptor
			ArtifactType string
			Layers       []descriptor
		}
		if json.Unmarshal(raw, &m) != nil || m.Subject.Digest != digest || m.ArtifactType != bundleType || len(m.Layers) != 1 || m.Layers[0].MediaType != bundleType {
			return blocked
		}
		blob, err := fetch("blob", m.Layers[0].Digest)
		if err != nil {
			return err
		}
		if err = enc.Encode(json.RawMessage(blob)); err != nil {
			return err
		}
	}
	return f.Sync()
}

type claim struct {
	Evidence
	predicate json.RawMessage
}

func check(run runner, kind, pin, typ string) ([]claim, error) {
	workflow := workflowRoot + kind + ".yml"
	raw, err := run("gh", "attestation", "verify", "manifest.json", "--bundle", "bundles.jsonl", "--repo", "sphr2k/platform", "--source-ref", "refs/heads/main", "--signer-workflow", workflow, "--signer-digest", pin, "--deny-self-hosted-runners", "--cert-oidc-issuer", "https://token.actions.githubusercontent.com", "--predicate-type", typ, "--format", "json")
	if err != nil {
		return nil, err
	}
	var rows []verified
	if json.Unmarshal(raw, &rows) != nil {
		return nil, blocked
	}
	var claims []claim
	for _, row := range rows {
		cert := row.VerificationResult.Signature.Certificate
		s := row.VerificationResult.Statement
		ids := invocation.FindStringSubmatch(cert.RunInvocationURI)
		if ids == nil || len(s.Subject) != 1 || s.PredicateType != typ || !commitID.MatchString(cert.SourceRepositoryDigest) {
			continue
		}
		sub := s.Subject[0]
		claims = append(claims, claim{Evidence{sub.Name + "@sha256:" + sub.Digest.SHA256, workflow, pin, cert.SourceRepositoryDigest, ids[1], ids[2], typ}, s.Predicate})
	}
	if len(claims) == 0 {
		return nil, blocked
	}
	return claims, nil
}

func selectRelease(ref string, builds, approvals []claim) (Release, error) {
	return selectProfile(ref, builds, approvals, false)
}
func selectProfile(ref string, builds, approvals []claim, edge bool) (Release, error) {
	var best Release
	for _, a := range approvals {
		var p Approval
		if json.Unmarshal(a.predicate, &p) != nil {
			continue
		}
		for _, b := range builds {
			r, err := matchApproval(b.Evidence, a.Evidence, p, edge)
			if err == nil && r.Image == ref && r.Sequence > best.Sequence {
				best = r
			}
		}
	}
	if best.Sequence == 0 {
		return Release{}, blocked
	}
	return best, nil
}
