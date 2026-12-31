package forge

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/go-github/v94/github"
	"github.com/sphr2k/forge/internal/forge/domain"
)

const githubPath = "/v1/sts/github/token"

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

func (h *STSHandler) githubExchange() *exchange {
	if h.issuer == nil {
		return nil
	}
	return &exchange{
		endpoint: endpoint{event: "forge.sts.exchange", usage: githubUsage},
		grants:   githubGrants{}, capacity: h.capacity,
		read: func(decode func(any) bool, _ *caller) (any, issueFunc, *refusal) {
			var req domain.TokenRequest
			if !decode(&req) || domain.ValidateRequest(req) != nil {
				return nil, nil, invalidRequest
			}
			return req, func(ctx context.Context) (any, string, *refusal) {
				issued, err := h.issuer.Issue(ctx, req)
				if err != nil {
					return nil, "", refusedGitHub(err)
				}
				if issued.Value == "" || issued.ExpiresAt.IsZero() {
					return nil, "", githubUpstream
				}
				return issued, "", nil
			}, nil
		},
	}
}

var (
	githubUpstream    = &refusal{status: http.StatusBadGateway, code: "github_upstream_error"}
	githubUnavailable = &refusal{status: http.StatusServiceUnavailable, code: "github_unavailable"}
)

func refusedGitHub(err error) *refusal {
	var rate *github.RateLimitError
	var abuse *github.AbuseRateLimitError
	if errors.As(err, &rate) || errors.As(err, &abuse) {
		return rateLimited
	}
	var api *github.ErrorResponse
	if errors.As(err, &api) && api.Response != nil {
		switch api.Response.StatusCode {
		case http.StatusNotFound:
			return &refusal{status: http.StatusNotFound, code: "repository_not_found"}
		case http.StatusTooManyRequests:
			return rateLimited
		case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return githubUnavailable
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return githubUnavailable
	}
	return githubUpstream
}
