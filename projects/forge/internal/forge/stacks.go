package forge

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sphr2k/forge/internal/forge/cloudflare"
)

// stackStateTTL covers one OpenTofu run.
const stackStateTTL = 30 * time.Minute

// stackHeader names the stack a job runs for. All stacks share one caller workflow, so GitHub's token does
// not tell them apart. The header only selects among principals bound to the pinned OpenTofu workflow.
const stackHeader = "Forge-Stack"

var stackName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// StackDefaults holds what every stack shares: the workflow that calls the pinned OpenTofu workflow,
// the bucket for the states and the Doppler project for the stacks' own configs.
type StackDefaults struct {
	OwnerID        string `yaml:"ownerId"`
	RepositoryID   string `yaml:"repositoryId"`
	Repository     string `yaml:"repository"`
	Workflow       string `yaml:"workflow"`
	Reusable       string `yaml:"reusable"`
	StateBucket    string `yaml:"stateBucket"`
	DopplerProject string `yaml:"dopplerProject"`
}

// StackConfig lists what one stack needs beyond its state and its Doppler config.
type StackConfig struct {
	// Dispatch also lets a manual or automated run on main plan and apply.
	Dispatch   bool              `yaml:"dispatch,omitempty"`
	Oracle     bool              `yaml:"oracle,omitempty"`
	Doppler    *DopplerGrant     `yaml:"doppler,omitempty"`
	Cloudflare []StackCloudflare `yaml:"cloudflare,omitempty"`
	// R2 lets an apply use objects outside its state. Plans do not get it.
	R2 *cloudflare.R2Policy `yaml:"r2,omitempty"`
}

// StackCloudflare names the permissions on the account, or on one zone. Plans get only the read ones.
type StackCloudflare struct {
	Zone  string   `yaml:"zone,omitempty"`
	Read  []string `yaml:"read"`
	Write []string `yaml:"write,omitempty"`
}

// expandStacks turns every stack into ordinary principals and grants, which ParsePolicy then validates
// like handwritten ones. Pull requests read, main also writes.
func (cfg *PolicyConfig) expandStacks() error {
	if len(cfg.Stacks) == 0 {
		return nil
	}
	if cfg.StackDefaults == nil {
		return errors.New("stacks require stackDefaults")
	}
	issuer := slices.IndexFunc(cfg.Issuers, IssuerConfig.actions)
	if issuer < 0 {
		return errors.New("stacks require a GitHub Actions issuer")
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Stacks)) {
		if !stackName.MatchString(name) {
			return fmt.Errorf("invalid stack name %q", name)
		}
		stack := cfg.Stacks[name]
		cfg.addStackRole(name, stack, cfg.Issuers[issuer].ID, "plan", pullRequestEvent)
		cfg.addStackRole(name, stack, cfg.Issuers[issuer].ID, "apply", pushAction)
		if stack.Dispatch {
			cfg.addStackRole(name, stack, cfg.Issuers[issuer].ID, "dispatch", manualEvent)
		}
	}
	return nil
}

func (cfg *PolicyConfig) addStackRole(name string, stack StackConfig, issuer, role, event string) {
	defaults := cfg.StackDefaults
	writing := event != pullRequestEvent
	mode, actions := privatePRMode, []string{"HeadObject", "GetObject"}
	if writing {
		mode, actions = privateMainMode, append(actions, "PutObject", "DeleteObject")
	}
	id := name + "-" + role
	cfg.Principals = append(cfg.Principals, PrincipalConfig{ID: id, stack: name, Issuer: issuer, Condition: "true", Actions: &ActionsBinding{
		Mode: mode, OwnerID: defaults.OwnerID, RepositoryID: defaults.RepositoryID, Repository: defaults.Repository,
		Event: event, Ref: "refs/heads/main", Workflow: defaults.Workflow, Reusable: defaults.Reusable,
	}})
	add := func(g GrantConfig) {
		g.Principal = id
		cfg.Grants = append(cfg.Grants, g)
	}
	ttl := stackStateTTL
	add(GrantConfig{Cloudflare: &CloudflareGrant{R2StateMaxTTL: &ttl, R2: &cloudflare.R2Policy{
		Buckets: []string{defaults.StateBucket}, Prefix: name + "/", Actions: actions}}})
	if writing {
		// An apply adds copies of its state but can neither read nor change them.
		add(GrantConfig{Cloudflare: &CloudflareGrant{R2: &cloudflare.R2Policy{
			Buckets: []string{defaults.StateBucket}, Prefix: "_backup/" + name + "/", Actions: []string{"PutObject"}}}})
		if stack.R2 != nil {
			add(GrantConfig{Cloudflare: &CloudflareGrant{R2: stack.R2}})
		}
	}
	secrets := stack.Doppler
	if secrets == nil {
		secrets = &DopplerGrant{Project: defaults.DopplerProject, Config: "prd_" + strings.ReplaceAll(name, "-", "_")}
	}
	add(GrantConfig{Doppler: secrets})
	if stack.Oracle {
		add(GrantConfig{Oracle: true})
	}
	for _, c := range stack.Cloudflare {
		permissions := slices.Clone(c.Read)
		if writing {
			permissions = append(permissions, c.Write...)
		}
		add(GrantConfig{Cloudflare: &CloudflareGrant{API: &cloudflare.APIGrant{Zone: c.Zone, Permissions: permissions}}})
	}
}
