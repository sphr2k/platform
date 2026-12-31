package forge

import (
	"errors"
	"regexp"
	"strings"
)

const (
	ociAudience        = "forge-oci"
	actionsIssuer      = "https://token.actions.githubusercontent.com"
	actionsUsage       = "github-actions"
	apiUsage           = "cloudflare-api"
	r2Usage            = "cloudflare-r2"
	mainRef            = "refs/heads/main"
	pullRequestEvent   = "pull_request"
	manualEvent        = "workflow_dispatch"
	scheduledEvent     = "schedule"
	githubHostedRunner = "github-hosted"
	selfHostedRunner   = "self-hosted"
)

// One Actions issuer may back several domains. The endpoint chooses the
// verifier before any principal is evaluated.
var actionsDomains = map[string]string{
	"forge-github": githubUsage, ociAudience: "oci",
	"forge-cloudflare-api": apiUsage, "forge-cloudflare-r2": r2Usage,
	"forge-doppler": dopplerUsage, "forge-oracle": oracleUsage,
	"forge-grants": grantsUsage,
}

type ActionsBinding struct {
	OwnerID      string `yaml:"ownerId"`
	RepositoryID string `yaml:"repositoryId"`
	Repository   string `yaml:"repository"`
	// A job for a pull request runs unreviewed code, so its grants only read. Every other job needs a protected ref.
	Event string `yaml:"event"`
	// Ref names the branch of the job. For a pull request it names the base branch.
	Ref         string `yaml:"ref"`
	Workflow    string `yaml:"workflow"`
	Environment string `yaml:"environment,omitempty"`
	// Reusable is OWNER/REPO/.github/workflows/FILE, called at refs/heads/main or at a commit. A caller on a
	// protected branch may leave out which one, because its reviewed source already decides that.
	Reusable           string   `yaml:"reusable,omitempty"`
	RunnerEnvironments []string `yaml:"runnerEnvironments,omitempty"`
}

var (
	pullRequestRef   = regexp.MustCompile(`^refs/pull/[1-9][0-9]*/merge$`)
	revision         = regexp.MustCompile("^[0-9a-f]{40}$")
	numericID        = regexp.MustCompile("^[1-9][0-9]*$")
	repositoryName   = regexp.MustCompile(`^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$`)
	workflowName     = regexp.MustCompile(`^[a-zA-Z0-9_.-]+\.ya?ml$`)
	reusableWorkflow = regexp.MustCompile(`^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+/\.github/workflows/[a-zA-Z0-9_.-]+\.ya?ml(@([0-9a-f]{40}|refs/heads/main))?$`)
)

func (b *ActionsBinding) validate(issuer IssuerConfig) error {
	if !issuer.actions() {
		if b != nil {
			return errors.New("actions binding requires GitHub Actions issuer")
		}
		return nil
	}
	if b == nil || !numericID.MatchString(b.OwnerID) || !numericID.MatchString(b.RepositoryID) ||
		!repositoryName.MatchString(b.Repository) || !workflowName.MatchString(b.Workflow) ||
		!strings.HasPrefix(b.Ref, "refs/heads/") || len(b.Ref) == len("refs/heads/") || strings.ContainsAny(b.Ref, "*?[] ") ||
		(b.Event != pushAction && b.Event != manualEvent && b.Event != scheduledEvent && b.Event != pullRequestEvent) ||
		(b.Reusable != "" && !reusableWorkflow.MatchString(b.Reusable)) {
		return errors.New("invalid or missing GitHub Actions binding")
	}
	// The pull request itself could change its caller, so only the policy may choose the reusable workflow.
	if b.Event == pullRequestEvent && (b.Ref != mainRef || !strings.Contains(b.Reusable, "@") || b.Environment != "") {
		return errors.New("a pull_request binding requires base main and a reusable workflow at main or a commit")
	}
	// Without a list, every runner class is accepted.
	if b.RunnerEnvironments == nil {
		return nil
	}
	// GitHub's signed runner_environment identifies a class, and gives Forge
	// no runner or runner-group identity to verify for self-hosted jobs. A
	// policy that names self-hosted accepts every self-hosted runner of the
	// repository.
	if len(b.RunnerEnvironments) != 1 ||
		(b.RunnerEnvironments[0] != githubHostedRunner && b.RunnerEnvironments[0] != selfHostedRunner) {
		return errors.New("runnerEnvironments must list exactly one of github-hosted or self-hosted")
	}
	return nil
}

func (b *ActionsBinding) matches(c map[string]any) bool {
	if b == nil {
		return true
	}
	ref := b.Ref
	if b.Event == pullRequestEvent {
		claimed, _ := c["ref"].(string)
		if !pullRequestRef.MatchString(claimed) || c["base_ref"] != strings.TrimPrefix(b.Ref, "refs/heads/") {
			return false
		}
		ref = claimed
	} else if c["ref_protected"] != "true" && c["ref_protected"] != true {
		return false
	}
	if c["repository_owner_id"] != b.OwnerID || c["repository_id"] != b.RepositoryID ||
		c["repository"] != b.Repository || c["ref"] != ref || c["event_name"] != b.Event ||
		(b.Environment != "" && c["environment"] != b.Environment) {
		return false
	}
	if b.RunnerEnvironments != nil {
		runner, _ := c["runner_environment"].(string)
		if !contains(b.RunnerEnvironments, runner) {
			return false
		}
	}
	caller := b.Repository + "/.github/workflows/" + b.Workflow + "@" + ref
	if c["workflow_ref"] != caller {
		return false
	}
	job, present := c["job_workflow_ref"]
	if b.Reusable == "" {
		return !present || job == caller
	}
	commit, _ := c["job_workflow_sha"].(string)
	if !revision.MatchString(commit) {
		return false
	}
	workflow, called, _ := strings.Cut(b.Reusable, "@")
	switch called {
	case "":
		return job == workflow+"@"+mainRef || job == workflow+"@"+commit
	case mainRef:
		return job == workflow+"@"+mainRef
	default:
		return called == commit && job == workflow+"@"+commit
	}
}

func (c IssuerConfig) actions() bool {
	return len(c.Usages) == 1 && c.Usages[0] == actionsUsage
}

func (c IssuerConfig) allows(usage string) bool {
	if !c.actions() {
		return contains(c.Usages, usage)
	}
	for _, aud := range c.Audiences {
		if actionsDomains[aud] == usage {
			return true
		}
	}
	return false
}

// validUsage requires distinct known usages. OCI stands alone because registry tokens pass through
// container clients, and GitHub Actions selects the credential type by audience.
func (c IssuerConfig) validUsage() bool {
	for i, usage := range c.Usages {
		switch usage {
		case "oci", actionsUsage:
			if len(c.Usages) != 1 {
				return false
			}
		case githubUsage, r2Usage, apiUsage, dopplerUsage:
		default:
			return false
		}
		if contains(c.Usages[:i], usage) {
			return false
		}
	}
	return len(c.Usages) > 0
}

func (c IssuerConfig) forAudience(aud string) IssuerConfig {
	c.Audiences = []string{aud}
	if c.actions() {
		c.Usages = []string{actionsDomains[aud]}
	}
	return c
}
