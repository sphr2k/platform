package forge

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"slices"
	"strconv"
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

func (h *STSHandler) exchangeDoppler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || h.doppler == nil {
		errorJSON(w, 404, "invalid_request")
		return
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var ids []string
	var authorized *DopplerGrant
	outcome := "delivery_failed"
	defer func() {
		h.log.Info("audit", "event", "forge.doppler.exchange", "request_id", requestID(), "principals", ids, "authorized", authorized, "outcome", outcome, "duration_ms", time.Since(started).Milliseconds())
	}()
	fail := func(status int, code string) {
		outcome = code
		errorJSON(w, status, code)
	}
	raw, access, ok := credentialsFromHeader(r.Header)
	if !ok {
		fail(401, "invalid_identity")
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
		fail(400, "invalid_request")
		return
	}
	controller := http.NewResponseController(w)
	if err := controller.SetReadDeadline(started.Add(20 * time.Second)); err == nil {
		defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
	}
	var scope DopplerGrant
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&scope) != nil || d.Decode(new(any)) != io.EOF || !doppler.ValidScope(scope.Project, scope.Config) {
		fail(400, "invalid_request")
		return
	}
	ident, err := h.auth.VerifyPair(ctx, raw, access, dopplerUsage)
	if err != nil {
		fail(401, "invalid_identity")
		return
	}
	ident.Stack = r.Header.Get(stackHeader)
	ids = h.auth.PrincipalIDs(ctx, ident)
	if !h.auth.covers(dopplerGrants{}, ids, scope) {
		fail(403, "permission_denied")
		return
	}
	authorized = &scope
	ctx, expire := context.WithDeadline(ctx, ident.Expires)
	defer expire()
	select {
	case h.capacity <- struct{}{}:
		defer func() { <-h.capacity }()
	default:
		w.Header().Set("Retry-After", "1")
		fail(429, "rate_limited")
		return
	}
	if ctx.Err() != nil {
		fail(401, "invalid_identity")
		return
	}
	ttl := h.auth.doppler.TTL
	issued, err := h.doppler.Issue(ctx, scope.Project, scope.Config, ttl)
	if err != nil {
		switch {
		case errors.Is(err, doppler.ErrCapacity), errors.Is(err, doppler.ErrQuota), errors.Is(err, doppler.ErrRateLimited):
			delay := doppler.RetryAfter(err)
			if delay <= 0 {
				delay = time.Minute
			}
			w.Header().Set("Retry-After", strconv.FormatInt(max(1, int64((delay-1)/time.Second)+1), 10))
			fail(429, "rate_limited")
		case errors.Is(err, doppler.ErrState):
			fail(503, "doppler_unavailable")
		default:
			fail(502, "doppler_upstream_error")
		}
		return
	}
	now := time.Now()
	if issued.Token == "" || !issued.ExpiresAt.After(now) || issued.ExpiresAt.After(now.Add(ttl)) {
		fail(502, "doppler_upstream_error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if json.NewEncoder(w).Encode(issued) == nil {
		outcome = "allowed"
	}
}
