package forge

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/sphr2k/forge/internal/forge/cloudflare"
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

// heldGrants lists what the principals may exchange, so that a job does not repeat its rights. All
// Cloudflare API grants fit into one token. Registry access is no exchange and is not listed.
func (a *Auth) heldGrants(ids []string) []heldGrant {
	held := []heldGrant{}
	var api []cloudflare.APIGrant
	for _, g := range a.grants {
		if !contains(ids, g.Principal) {
			continue
		}
		switch {
		case g.Oracle:
			held = append(held, heldGrant{Type: oracleUsage})
		case g.Doppler != nil:
			held = append(held, heldGrant{dopplerUsage, g.Doppler})
		case g.GitHub != nil:
			held = append(held, heldGrant{"github", g.GitHub})
		case g.Cloudflare != nil && g.Cloudflare.API != nil:
			api = append(api, *g.Cloudflare.API)
		case g.Cloudflare != nil:
			for _, r2 := range g.Cloudflare.R2.Grants() {
				held = append(held, heldGrant{r2Usage, exchangeRequest{
					Account: a.cloudflare.Account, TTL: seconds(g.Cloudflare.R2.MaxTTL), R2: &r2}})
			}
		}
	}
	if len(api) > 0 {
		held = append(held, heldGrant{apiUsage, exchangeRequest{
			Account: a.cloudflare.Account, TTL: seconds(a.cloudflare.MaxTTL), API: api}})
	}
	return held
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
	started := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var ids []string
	outcome := "delivery_failed"
	defer func() {
		h.log.Info("audit", "event", "forge.grants.list", "request_id", requestID(), "principals", ids, "outcome", outcome, "duration_ms", time.Since(started).Milliseconds())
	}()
	fail := func(status int, code string) {
		outcome = code
		errorJSON(w, status, code)
	}
	raw, ok := tokenFromHeader(r.Header)
	if !ok {
		fail(http.StatusUnauthorized, "invalid_identity")
		return
	}
	ident, err := h.auth.VerifyFor(ctx, raw, grantsUsage)
	if err != nil {
		fail(http.StatusUnauthorized, "invalid_identity")
		return
	}
	ident.Stack = r.Header.Get(stackHeader)
	ids = h.auth.PrincipalIDs(ctx, ident)
	if len(ids) == 0 {
		fail(http.StatusForbidden, "permission_denied")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if json.NewEncoder(w).Encode(map[string]any{"grants": h.auth.heldGrants(ids)}) == nil {
		outcome = "allowed"
	}
}
