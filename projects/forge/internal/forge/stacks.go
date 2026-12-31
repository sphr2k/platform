package forge

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sphr2k/forge/internal/forge/cloudflare"
)

// stackHeader names the stack a job runs for. The stacks of a repository share one caller workflow, so GitHub's
// token does not tell them apart. The header only selects among principals bound to the calling workflow.
const stackHeader = "Forge-Stack"

var stackName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// StackDefaults holds what the stacks share: the workflow that calls the shared OpenTofu workflow,
// the bucket for the states and the Doppler project for the stacks' own configs.
type StackDefaults struct {
	OwnerID        string `yaml:"ownerId"`
	RepositoryID   string `yaml:"repositoryId"`
	Repository     string `yaml:"repository"`
	Workflow       string `yaml:"workflow"`
	Reusable       string `yaml:"reusable"`
	StateBucket    string `yaml:"stateBucket"`
	DopplerProject string `yaml:"dopplerProject"`
	// StateMaxTTL is how long a job may use the state. It has to cover the longest OpenTofu run.
	StateMaxTTL time.Duration `yaml:"stateMaxTTL"`
}

// StackConfig lists what one stack needs beyond its state and its Doppler config.
type StackConfig struct {
	// Overrides replaces single defaults, for example for a stack in another repository.
	Overrides StackDefaults `yaml:",inline"`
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

// over returns the values of d and the defaults for what it leaves out. A repository and its ID come
// together, so that no principal mixes two repositories.
func (d StackDefaults) over(defaults StackDefaults) (StackDefaults, error) {
	if (d.Repository == "") != (d.RepositoryID == "") || d.OwnerID != "" && d.Repository == "" {
		return d, errors.New("another repository needs both repository and repositoryId")
	}
	return StackDefaults{
		OwnerID:        cmp.Or(d.OwnerID, defaults.OwnerID),
		RepositoryID:   cmp.Or(d.RepositoryID, defaults.RepositoryID),
		Repository:     cmp.Or(d.Repository, defaults.Repository),
		Workflow:       cmp.Or(d.Workflow, defaults.Workflow),
		Reusable:       cmp.Or(d.Reusable, defaults.Reusable),
		StateBucket:    cmp.Or(d.StateBucket, defaults.StateBucket),
		DopplerProject: cmp.Or(d.DopplerProject, defaults.DopplerProject),
		StateMaxTTL:    cmp.Or(d.StateMaxTTL, defaults.StateMaxTTL),
	}, nil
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
		shared, err := stack.Overrides.over(*cfg.StackDefaults)
		if err != nil {
			return fmt.Errorf("stack %q: %w", name, err)
		}
		cfg.addStackRole(name, stack, shared, cfg.Issuers[issuer].ID, "plan", pullRequestEvent)
		cfg.addStackRole(name, stack, shared, cfg.Issuers[issuer].ID, "apply", pushAction)
		if stack.Dispatch {
			cfg.addStackRole(name, stack, shared, cfg.Issuers[issuer].ID, "dispatch", manualEvent)
		}
	}
	return nil
}

func (cfg *PolicyConfig) addStackRole(name string, stack StackConfig, shared StackDefaults, issuer, role, event string) {
	writing := event != pullRequestEvent
	actions := []string{"HeadObject", "GetObject"}
	if writing {
		actions = append(actions, "PutObject", "DeleteObject")
	}
	id := name + "-" + role
	cfg.Principals = append(cfg.Principals, PrincipalConfig{ID: id, stack: name, Issuer: issuer, Condition: "true", Actions: &ActionsBinding{
		OwnerID: shared.OwnerID, RepositoryID: shared.RepositoryID, Repository: shared.Repository,
		Event: event, Ref: mainRef, Workflow: shared.Workflow, Reusable: shared.Reusable,
	}})
	add := func(g GrantConfig) {
		g.Principal = id
		cfg.Grants = append(cfg.Grants, g)
	}
	add(GrantConfig{Cloudflare: &CloudflareGrant{R2: &cloudflare.R2Policy{
		Buckets: []string{shared.StateBucket}, Prefix: name + "/", Actions: actions, MaxTTL: shared.StateMaxTTL}}})
	if writing {
		// An apply adds copies of its state but can neither read nor change them.
		add(GrantConfig{Cloudflare: &CloudflareGrant{R2: &cloudflare.R2Policy{
			Buckets: []string{shared.StateBucket}, Prefix: "_backup/" + name + "/", Actions: []string{"PutObject"}}}})
		if stack.R2 != nil {
			add(GrantConfig{Cloudflare: &CloudflareGrant{R2: stack.R2}})
		}
	}
	secrets := stack.Doppler
	if secrets == nil {
		secrets = &DopplerGrant{Project: shared.DopplerProject, Config: "prd_" + strings.ReplaceAll(name, "-", "_")}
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
