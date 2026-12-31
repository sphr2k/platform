package forge

import (
	"errors"
	"fmt"

	"github.com/sphr2k/forge/internal/forge/domain"
)

// githubGrants allow installation tokens of the GitHub App.
type githubGrants struct{}

func (githubGrants) in(g GrantConfig) bool { return g.GitHub != nil }

func (githubGrants) validate(g GrantConfig, issuer IssuerConfig, _ *Auth) error {
	if !issuer.allows(githubUsage) {
		return errGrantUsage
	}
	if err := domain.ValidateScope(g.GitHub.Scope, true); err != nil {
		return fmt.Errorf("grant: %w", err)
	}
	if len(g.GitHub.Permissions.Repository)+len(g.GitHub.Permissions.Organization) == 0 {
		return errors.New("empty GitHub grant permissions")
	}
	return domain.ValidatePermissions(g.GitHub.Permissions)
}

func (githubGrants) readOnly(g GrantConfig) bool {
	for _, set := range []map[string]string{g.GitHub.Permissions.Repository, g.GitHub.Permissions.Organization} {
		for _, level := range set {
			if level != "read" {
				return false
			}
		}
	}
	return true
}

func (githubGrants) covers(_ *Auth, held []GrantConfig, request any) bool {
	q, ok := request.(domain.TokenRequest)
	grants := make([]domain.Grant, len(held))
	for i, g := range held {
		grants[i] = *g.GitHub
	}
	return ok && domain.Covers(grants, q)
}

// list leaves out name patterns, because a request names its repositories exactly.
func (githubGrants) list(_ *Auth, held []GrantConfig) []heldGrant {
	var listed []heldGrant
	for _, g := range held {
		q := domain.TokenRequest(*g.GitHub)
		q.Scope.Repositories.Names = q.Scope.Repositories.Exact()
		if domain.ValidateRequest(q) == nil {
			listed = append(listed, heldGrant{"github", q})
		}
	}
	return listed
}
