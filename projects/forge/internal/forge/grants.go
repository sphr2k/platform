package forge

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

const (
	grantsUsage = "grants"
	grantsPath  = "/v1/sts/grants"
)

// heldGrant is one credential the caller may request. Type is the audience without its prefix, and
// Request is a valid body for that exchange. An Oracle request needs the job's own key and has no body here.
type heldGrant struct {
	Type    string `json:"type"`
	Request any    `json:"request,omitempty"`
}

// grantType owns every decision about the grants of one type. The entries it gets are its own, see in.
type grantType interface {
	// in reports whether the policy entry holds a grant of this type.
	in(g GrantConfig) bool
	// validate checks a grant whose principal has this issuer. a holds the provider sections of the policy.
	validate(g GrantConfig, issuer IssuerConfig, a *Auth) error
	// readOnly reports whether a grant can only read, as a pull request may.
	readOnly(g GrantConfig) bool
	// covers reports whether the grants together allow the request of this type's exchange.
	covers(a *Auth, held []GrantConfig, request any) bool
	// list returns the grants as requests that the exchange accepts.
	list(a *Auth, held []GrantConfig) []heldGrant
}

// grantTypes is also the order of the listing.
var grantTypes = []grantType{ociGrants{}, githubGrants{}, r2Grants{}, dopplerGrants{}, oracleGrants{}, apiGrants{}}

var errGrantUsage = errors.New("grant and principal issuer usage mismatch")

func (g GrantConfig) grantType() (grantType, error) {
	var found []grantType
	for _, t := range grantTypes {
		if t.in(g) {
			found = append(found, t)
		}
	}
	if len(found) != 1 {
		return nil, fmt.Errorf("a grant of principal %q must hold exactly one resource", g.Principal)
	}
	return found[0], nil
}

// held returns the grants of one type that these principals hold.
func (a *Auth) held(t grantType, principals []string) []GrantConfig {
	var held []GrantConfig
	for _, g := range a.grants {
		if t.in(g) && contains(principals, g.Principal) {
			held = append(held, g)
		}
	}
	return held
}

func (a *Auth) covers(t grantType, principals []string, request any) bool {
	return t.covers(a, a.held(t, principals), request)
}

// heldGrants lists what the principals may exchange, so that a job does not repeat its rights.
func (a *Auth) heldGrants(principals []string) []heldGrant {
	listed := []heldGrant{}
	for _, t := range grantTypes {
		listed = append(listed, t.list(a, a.held(t, principals))...)
	}
	return listed
}

// seconds leaves out a lifetime that the policy does not set. The default then applies.
func seconds(d time.Duration) *int64 {
	if d == 0 {
		return nil
	}
	n := int64(d / time.Second)
	return &n
}

func (h *STSHandler) listGrants(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		errorJSON(w, http.StatusNotFound, "invalid_request")
		return
	}
	h.serve(w, r, endpoint{event: "forge.grants.list", usage: grantsUsage}, func(_ context.Context, c *caller) (any, *refusal) {
		if len(c.principals) == 0 {
			return nil, permissionDenied
		}
		return map[string]any{"grants": h.auth.heldGrants(c.principals)}, nil
	})
}
