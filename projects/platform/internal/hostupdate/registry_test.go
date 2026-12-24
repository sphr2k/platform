package hostupdate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/platform/internal/evidence"
	"github.com/sphr2k/platform/projects/platform/internal/evidence/evidencetest"
)

const releaseWorkflow = workflowRoot + "release.yml"

func buildClaims() evidence.Claims {
	return evidence.Claims{
		Signer: "https://github.com/" + releaseWorkflow + "@" + ciRevision, SignerDigest: ciRevision, Issuer: issuer,
		RunnerEnvironment: "github-hosted", RunInvocation: "https://github.com/sphr2k/platform/actions/runs/12/attempts/2",
		SourceRepository: sourceRepo, SourceDigest: strings.Repeat("a", 40), SourceRef: "refs/heads/main",
		Subjects:      []evidence.Subject{{Name: "ghcr.io/sphr2k/platform/kairos-k3s", SHA256: strings.Repeat("b", 64)}},
		PredicateType: buildType,
	}
}

func TestVerifiedClaims(t *testing.T) {
	c := buildClaims()
	ref := c.Subjects[0].Name + "@sha256:" + c.Subjects[0].SHA256
	build, err := accept(c, releaseWorkflow, buildType, clusterHosts.revisions)
	if err != nil {
		t.Fatal(err)
	}
	builds := []claim{build}
	if _, err = selectProfile(ref, builds, nil, clusterHosts); err == nil {
		t.Fatal("build alone authorized")
	}
	signer := Evidence{ref, workflowRoot + "approve.yml", ciRevision, c.SourceDigest, "15", "1", approvalType}
	p := json.RawMessage(fmt.Sprintf(`{"channel":"k3s","variant":"generic","approvalRun":"https://github.com/sphr2k/platform/actions/runs/15","source":"%s","run":"12","attempt":"2","sequence":5}`, c.SourceDigest))
	approvals := []claim{{signer, p}}
	if got, err := selectProfile(ref, builds, approvals, clusterHosts); err != nil || got.Sequence != 5 {
		t.Fatal(got, err)
	}
	if _, err = selectProfile(ref+"0", builds, approvals, clusterHosts); err == nil {
		t.Fatal("wrong target")
	}
}

func TestRulesRejectClaims(t *testing.T) {
	const other = "https://github.com/sphr2k/ci/.github/workflows/platform-kairos-"
	for name, change := range map[string]func(*evidence.Claims){
		"issuer":                 func(c *evidence.Claims) { c.Issuer += "/other" },
		"approval workflow":      func(c *evidence.Claims) { c.Signer = other + "approve.yml@" + ciRevision },
		"workflow with suffix":   func(c *evidence.Claims) { c.Signer = other + "release.yml.other.yml@" + ciRevision },
		"workflow with prefix":   func(c *evidence.Claims) { c.Signer = "https://example.com/" + c.Signer },
		"workflow without ref":   func(c *evidence.Claims) { c.Signer = other + "release.yml" },
		"workflow in other repo": func(c *evidence.Claims) { c.Signer = strings.Replace(c.Signer, "sphr2k/ci", "sphr2k/platform", 1) },
		"signer digest":          func(c *evidence.Claims) { c.SignerDigest = strings.Repeat("c", 40) },
		"self-hosted runner":     func(c *evidence.Claims) { c.RunnerEnvironment = "self-hosted" },
		"unknown runner":         func(c *evidence.Claims) { c.RunnerEnvironment = "" },
		"source repository":      func(c *evidence.Claims) { c.SourceRepository += "-fork" },
		"source ref":             func(c *evidence.Claims) { c.SourceRef = "refs/heads/main-2" },
		"source commit":          func(c *evidence.Claims) { c.SourceDigest = "main" },
		"run": func(c *evidence.Claims) {
			c.RunInvocation = "https://github.com/sphr2k/other/actions/runs/12/attempts/2"
		},
		"predicate type": func(c *evidence.Claims) { c.PredicateType = approvalType },
		"no subject":     func(c *evidence.Claims) { c.Subjects = nil },
		"second subject": func(c *evidence.Claims) { c.Subjects = append(c.Subjects, c.Subjects[0]) },
	} {
		c := buildClaims()
		change(&c)
		if _, err := accept(c, releaseWorkflow, buildType, clusterHosts.revisions); err == nil {
			t.Error("accepted", name)
		}
	}
}

func TestPublishedEdgeEvidence(t *testing.T) {
	registry := evidencetest.New(t)
	verify := func(ref string, host profile) (Release, error) {
		return verifyRelease(t.Context(), evidence.Client{Transport: registry}, evidencetest.Trust(t), ref, host)
	}
	got, err := verify(evidencetest.Ref, edgeHost)
	if err != nil || got.Image != evidencetest.Ref || got.Sequence != 2 || got.ApprovalRun != "51564001542" {
		t.Fatal(got, err)
	}
	if _, err = verify(evidencetest.Ref, clusterHosts); err == nil {
		t.Fatal("edge image accepted by k3s")
	}
	_, digest, _ := strings.Cut(evidencetest.Ref, "@")
	if _, err = verify("ghcr.io/sphr2k/platform/kairos-k3s@"+digest, clusterHosts); err == nil {
		t.Fatal("evidence accepted for another repository")
	}

	build, approval := evidencetest.File(t, "build-manifest.json"), evidencetest.File(t, "approval-manifest.json")
	attach := func(manifests ...[]byte) {
		type entry struct {
			MediaType    string `json:"mediaType"`
			ArtifactType string `json:"artifactType"`
			Digest       string `json:"digest"`
			Size         int    `json:"size"`
		}
		index := struct {
			MediaType string  `json:"mediaType"`
			Manifests []entry `json:"manifests"`
		}{MediaType: "application/vnd.oci.image.index.v1+json"}
		for _, m := range manifests {
			index.Manifests = append(index.Manifests, entry{"application/vnd.oci.image.manifest.v1+json", bundleType, registry.Put(m), len(m)})
		}
		registry.Referrers, _ = json.Marshal(index)
	}
	attach(build, approval)
	if _, err = verify(evidencetest.Ref, edgeHost); err != nil {
		t.Fatal(err)
	}
	attach(build)
	if _, err = verify(evidencetest.Ref, edgeHost); !errors.Is(err, evidence.SignatureMissing) {
		t.Fatal("accepted without approval", err)
	}
	attach()
	if _, err = verify(evidencetest.Ref, edgeHost); !errors.Is(err, evidence.SignatureMissing) {
		t.Fatal("accepted without evidence", err)
	}
	// One malformed bundle spoils the valid ones beside it.
	for from, to := range map[string]string{
		digest:                          "sha256:" + strings.Repeat("0", 64),
		`"artifactType":"` + bundleType: `"artifactType":"application/other`,
		`"layers":[{"mediaType":"` + bundleType + `"`: `"layers":[{"mediaType":"application/vnd.dev.sigstore.bundle.v0.4+json"`,
	} {
		changed := bytes.Replace(approval, []byte(from), []byte(to), 1)
		if bytes.Equal(changed, approval) {
			t.Fatal("fixture does not contain", from)
		}
		attach(build, approval, changed)
		if _, err = verify(evidencetest.Ref, edgeHost); !errors.Is(err, blocked) {
			t.Fatal("accepted beside a malformed bundle", err)
		}
	}
	many := make([][]byte, 65)
	for i := range many {
		many[i] = approval
	}
	attach(many...)
	if _, err = verify(evidencetest.Ref, edgeHost); !errors.Is(err, blocked) {
		t.Fatal("accepted too many bundles", err)
	}
	registry.Content[digest] = []byte("bad")
	if _, err = verify(evidencetest.Ref, edgeHost); !errors.Is(err, evidence.EvidenceInvalid) {
		t.Fatal("accepted a corrupt manifest", err)
	}
}
