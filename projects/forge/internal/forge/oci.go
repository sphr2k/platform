package forge

import (
	"context"
	"errors"
	"path"
	"slices"
)

type OCIGrant struct {
	Repositories []string `yaml:"repositories"`
	Actions      []string `yaml:"actions"`
}

// ociGrants allow the registry proxy. It is no exchange, so nothing is listed.
type ociGrants struct{}

type ociRequest struct{ repository, action string }

func (ociGrants) in(g GrantConfig) bool { return g.OCI != nil }

func (ociGrants) validate(g GrantConfig, issuer IssuerConfig, _ *Auth) error {
	if !issuer.allows("oci") {
		return errGrantUsage
	}
	if len(g.OCI.Repositories) == 0 || len(g.OCI.Actions) == 0 {
		return errors.New("empty OCI grant")
	}
	for _, p := range g.OCI.Repositories {
		if p == "" {
			return errors.New("empty OCI pattern")
		}
		if _, err := path.Match(p, "sphr2k/test"); err != nil {
			return err
		}
	}
	for _, action := range g.OCI.Actions {
		if action != pullAction && action != pushAction {
			return errors.New("unknown OCI action")
		}
	}
	return nil
}

func (ociGrants) readOnly(g GrantConfig) bool {
	return !slices.ContainsFunc(g.OCI.Actions, func(action string) bool { return action != pullAction })
}

func (ociGrants) covers(_ *Auth, held []GrantConfig, request any) bool {
	q, ok := request.(ociRequest)
	return ok && slices.ContainsFunc(held, func(g GrantConfig) bool {
		return contains(g.OCI.Actions, q.action) && slices.ContainsFunc(g.OCI.Repositories, func(pattern string) bool {
			match, _ := path.Match(pattern, q.repository)
			return match
		})
	})
}

func (ociGrants) list(*Auth, []GrantConfig) []heldGrant { return nil }

func (a *Auth) Allowed(ctx context.Context, ident *VerifiedIdentity, repo, action string) bool {
	return a.covers(ociGrants{}, a.PrincipalIDs(ctx, ident), ociRequest{repo, action})
}

// HasOCI reports whether the policy grants registry access, which turns on the registry proxy.
func (a *Auth) HasOCI() bool {
	return slices.ContainsFunc(a.grants, ociGrants{}.in)
}
