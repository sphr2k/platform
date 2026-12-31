package forge

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/sphr2k/forge/internal/forge/doppler"
)

const (
	dopplerUsage = "doppler"
	dopplerPath  = "/v1/sts/doppler/token"
)

type DopplerConfig struct {
	TokenBudget int           `yaml:"tokenBudget"`
	TTL         time.Duration `yaml:"ttl"`
}

func (c DopplerConfig) validate() error {
	if c.TokenBudget < 1 || c.TokenBudget > doppler.MaxCapacity ||
		c.TTL < time.Second || c.TTL > doppler.MaxTTL || c.TTL%time.Second != 0 {
		return errors.New("invalid Doppler token budget or lifetime")
	}
	return nil
}

type DopplerGrant struct {
	Project string `yaml:"project" json:"project"`
	Config  string `yaml:"config" json:"config"`
}

// dopplerGrants allow read-only service tokens, each for one exact config.
type dopplerGrants struct{}

func (dopplerGrants) in(g GrantConfig) bool { return g.Doppler != nil }

func (dopplerGrants) validate(g GrantConfig, issuer IssuerConfig, a *Auth) error {
	if a.doppler == nil || !issuer.allows(dopplerUsage) || !doppler.ValidScope(g.Doppler.Project, g.Doppler.Config) {
		return errors.New("expected configured Doppler issuer and one exact project and config")
	}
	return nil
}

func (dopplerGrants) readOnly(GrantConfig) bool { return true }

func (dopplerGrants) covers(_ *Auth, held []GrantConfig, request any) bool {
	scope, ok := request.(DopplerGrant)
	return ok && slices.ContainsFunc(held, func(g GrantConfig) bool { return *g.Doppler == scope })
}

func (dopplerGrants) list(_ *Auth, held []GrantConfig) []heldGrant {
	var listed []heldGrant
	for _, g := range held {
		listed = append(listed, heldGrant{dopplerUsage, *g.Doppler})
	}
	return listed
}

type dopplerIssuer interface {
	Issue(context.Context, string, string, time.Duration) (doppler.Credential, error)
}

func (h *STSHandler) ConfigureDoppler() error {
	cfg := h.auth.doppler
	if cfg == nil {
		return nil
	}
	provider, err := doppler.New(os.Getenv("DOPPLER_ISSUER_TOKEN"), os.Getenv("DOPPLER_STATE_FILE"), cfg.TokenBudget, nil)
	if err != nil {
		return errors.New("unavailable Doppler issuer or reservation state")
	}
	h.doppler = provider
	return nil
}

func (h *STSHandler) dopplerExchange() *exchange {
	if h.doppler == nil {
		return nil
	}
	return &exchange{
		endpoint: endpoint{event: "forge.doppler.exchange", usage: dopplerUsage},
		grants:   dopplerGrants{}, capacity: h.capacity,
		read: func(decode func(any) bool, _ *caller) (any, issueFunc, *refusal) {
			var scope DopplerGrant
			if !decode(&scope) || !doppler.ValidScope(scope.Project, scope.Config) {
				return nil, nil, invalidRequest
			}
			return scope, func(ctx context.Context) (any, string, *refusal) {
				ttl := h.auth.doppler.TTL
				issued, err := h.doppler.Issue(ctx, scope.Project, scope.Config, ttl)
				if err != nil {
					return nil, "", refusedDoppler(err)
				}
				now := time.Now()
				if issued.Token == "" || !issued.ExpiresAt.After(now) || issued.ExpiresAt.After(now.Add(ttl)) {
					return nil, "", refusedDoppler(nil)
				}
				return issued, "", nil
			}, nil
		},
	}
}

func refusedDoppler(err error) *refusal {
	switch {
	case errors.Is(err, doppler.ErrCapacity), errors.Is(err, doppler.ErrQuota), errors.Is(err, doppler.ErrRateLimited):
		return &refusal{status: http.StatusTooManyRequests, code: "rate_limited", retryAfter: doppler.RetryAfter(err)}
	case errors.Is(err, doppler.ErrState):
		return &refusal{status: http.StatusServiceUnavailable, code: "doppler_unavailable"}
	default:
		return &refusal{status: http.StatusBadGateway, code: "doppler_upstream_error"}
	}
}
