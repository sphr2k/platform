// Package imageguard compiles public registry trust rules independently of Kubernetes.
package imageguard

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	api "github.com/sphr2k/platform/projects/platform/api/v1alpha1"
	"oras.land/oras-go/v2/registry"
)

type Rule struct {
	Trust    api.TrustTemplate
	Identity string
}
type Policy struct {
	Mode     string
	Rules    map[string]Rule
	Unsigned map[string]bool
}

var pin = regexp.MustCompile("^[a-f0-9]{64}$")
var githubRepo = regexp.MustCompile("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
var refPrefix = regexp.MustCompile("^refs/(heads|tags)/[^ *@\n]*[*]$")
var workflowFile = regexp.MustCompile("^[A-Za-z0-9_.-]+[.]ya?ml$")

func validTrust(t api.TrustTemplate) bool {
	switch t.TrustRoot {
	case "github":
		if t.Issuer != "https://token.actions.githubusercontent.com" || !githubRepo.MatchString(t.SourceRepository) || !strings.HasPrefix(t.SourceRef, "refs/") || t.PredicateType != "https://slsa.dev/provenance/v1" || t.TransparencyLog != "disabled" || t.CertificateTransparency != "disabled" {
			return false
		}
	case "", "sigstore":
		if t.SourceRepository != "" || t.SourceRef != "" {
			return false
		}
	default:
		return false
	}
	if (t.Issuer == "") == (t.PublicKeyURL == "") {
		return false
	}
	u, err := url.Parse(t.Issuer + t.PublicKeyURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	for _, check := range []api.Requirement{t.TransparencyLog, t.CertificateTransparency} {
		if check != "required" && check != "disabled" {
			return false
		}
	}
	return t.SPKISHA256 == "" || (t.PublicKeyURL != "" && pin.MatchString(t.SPKISHA256))
}

// A trailing * accepts every branch or tag with that prefix. A bare * also accepts
// commits and requires a template that constrains the calling repository.
func validRef(ref string, t api.TrustTemplate) bool {
	if ref == "*" {
		return t.SourceRepository != ""
	}
	return refPrefix.MatchString(ref) || strings.HasPrefix(ref, "refs/") && !strings.ContainsAny(ref, " *@\n")
}

func identity(s api.Signer, t api.TrustTemplate) (string, error) {
	shorthand := s.Repository != "" || s.Workflow != "" || s.Ref != ""
	if t.PublicKeyURL != "" && !shorthand && s.Identity == "" {
		return "", nil
	}
	if t.Issuer != "" {
		if !shorthand && strings.TrimSpace(s.Identity) != "" && !strings.Contains(s.Identity, "*") {
			return s.Identity, nil
		}
		if s.Identity == "" && githubRepo.MatchString(s.Repository) && workflowFile.MatchString(s.Workflow) && validRef(s.Ref, t) {
			return "https://github.com/" + s.Repository + "/.github/workflows/" + s.Workflow + "@" + s.Ref, nil
		}
	}
	return "", errors.New("expected exactly one keyless identity or a public key without identity")
}

// Patterns are exact repositories or a namespace followed by /*.
func matches(pattern, repo string) bool {
	return pattern == repo || strings.HasSuffix(pattern, "/*") && strings.HasPrefix(repo, strings.TrimSuffix(pattern, "*"))
}

func Compile(spec api.ImageGuardPolicySpec) (Policy, error) {
	if spec.Mode != "audit" && spec.Mode != "enforce" {
		return Policy{}, errors.New("invalid mode")
	}
	p := Policy{Mode: spec.Mode, Rules: map[string]Rule{}, Unsigned: map[string]bool{}}
	for name, t := range spec.Templates {
		if name == "" || !validTrust(t) {
			return Policy{}, fmt.Errorf("invalid template %q", name)
		}
	}
	for name, s := range spec.Signers {
		t, ok := spec.Templates[s.Extends]
		if !ok || name == "" || len(s.Images) == 0 {
			return Policy{}, fmt.Errorf("invalid signer %q", name)
		}
		id, err := identity(s, t)
		if err != nil {
			return Policy{}, fmt.Errorf("signer %q: %w", name, err)
		}
		for _, pattern := range s.Images {
			repo := strings.TrimSuffix(pattern, "/*")
			ref, err := registry.ParseReference(repo)
			if err != nil || ref.Reference != "" || strings.Contains(repo, "*") {
				return Policy{}, fmt.Errorf("invalid repository %q", pattern)
			}
			for other := range p.Rules {
				if matches(other, pattern) || matches(pattern, other) {
					return Policy{}, errors.New("overlapping image rules")
				}
			}
			p.Rules[pattern] = Rule{Trust: t, Identity: id}
		}
	}
	for _, raw := range spec.Unsigned {
		image := string(raw)
		repo, digest, ok := strings.Cut(image, "@sha256:")
		ref, err := registry.ParseReference(repo)
		if (ok && !pin.MatchString(digest)) || err != nil || ref.Reference != "" || strings.Contains(repo, "*") || p.Unsigned[image] {
			return Policy{}, errors.New("invalid or duplicate unsigned image")
		}
		if _, found := p.Lookup(repo); found {
			return Policy{}, errors.New("unsigned image overlaps signer")
		}
		p.Unsigned[image] = true
	}
	return p, nil
}

func (p Policy) Lookup(repo string) (Rule, bool) {
	for pattern, r := range p.Rules {
		if matches(pattern, repo) {
			return r, true
		}
	}
	return Rule{}, false
}

// Coverage classifies a reported reference without making an admission decision.
func (p Policy) Coverage(id string) string {
	repo, digest, ok := strings.Cut(id, "@sha256:")
	if !ok || !pin.MatchString(digest) {
		return "unresolved"
	}
	ref, err := registry.ParseReference(repo)
	if err != nil || ref.Reference != "" {
		return "unresolved"
	}
	if _, ok := p.Lookup(repo); ok {
		return "signer"
	}
	if p.Unsigned[id] || p.Unsigned[repo] {
		return "exception"
	}
	return "uncovered"
}
