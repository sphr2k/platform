package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

var (
	ErrLimited  = errors.New("cloudflare rate or inventory limit reached")
	errAPI      = errors.New("cloudflare account token operation failed")
	errAPIGrant = errors.New("invalid Cloudflare API grant")
	apiID       = regexp.MustCompile("^[a-f0-9]{32}$")
)

const (
	accountScope = "com.cloudflare.api.account"
	zoneScope    = accountScope + ".zone"
)

type apiGroupKey struct{ name, scope string }

// Explicit native names and scopes only. Cloudflare API-token and account
// member administration are reserved for the broker's own bootstrap.
var apiScopes = map[string][]string{
	"Account Settings Read":            {accountScope},
	"Workers Metadata Read-Only":       {accountScope},
	"Workers Scripts Read":             {accountScope},
	"Workers Scripts Write":            {accountScope},
	"Workers KV Storage Metadata Read": {accountScope},
	"Workers KV Storage Read":          {accountScope},
	"Workers KV Storage Write":         {accountScope},
	"Workers R2 Storage Metadata Read": {accountScope},
	"Workers R2 Storage Read":          {accountScope},
	"Workers R2 Storage Write":         {accountScope},
	"Access: Apps Read":                {accountScope},
	"Access: Apps Write":               {accountScope},
	"Access: Policies Read":            {accountScope},
	"Access: Policies Write":           {accountScope},
	"Access: Apps and Policies Read":   {accountScope, zoneScope},
	"Access: Apps and Policies Write":  {accountScope, zoneScope},
	"Access: Service Tokens Read":      {accountScope},
	"Access: Service Tokens Write":     {accountScope},
	"MCP Portals Read":                 {accountScope},
	"MCP Portals Write":                {accountScope},
	"Zone Read":                        {zoneScope},
	"DNS Read":                         {zoneScope},
	"DNS Write":                        {zoneScope},
}

type APIGrant struct {
	Zone        string   `yaml:"zone,omitempty" json:"zone,omitempty"`
	Permissions []string `yaml:"permissions" json:"permissions"`
}

func (g APIGrant) scope() string {
	if g.Zone != "" {
		return zoneScope
	}
	return accountScope
}

func (g APIGrant) Validate() error {
	if g.Zone != "" && !apiID.MatchString(g.Zone) || len(g.Permissions) == 0 {
		return errAPIGrant
	}
	for i, p := range g.Permissions {
		if !slices.Contains(apiScopes[p], g.scope()) || slices.Contains(g.Permissions[:i], p) {
			return errAPIGrant
		}
	}
	return nil
}

func CoversAPI(grants, requested []APIGrant) bool {
	if len(requested) == 0 {
		return false
	}
	for _, g := range grants {
		if g.Validate() != nil {
			return false
		}
	}
	for _, r := range requested {
		if r.Validate() != nil {
			return false
		}
		for _, p := range r.Permissions {
			if !slices.ContainsFunc(grants, func(g APIGrant) bool { return g.Zone == r.Zone && slices.Contains(g.Permissions, p) }) {
				return false
			}
		}
	}
	return true
}

type API struct {
	account, token string
	budget         int
	logger         *slog.Logger
	client         *http.Client
	groups         map[apiGroupKey]string
	// Serialize inventory and creation within this process. Keep only names and
	// deadlines for creations that may not yet be visible in the list API.
	gate    chan struct{}
	pending map[string]time.Time
}

func NewAPI(ctx context.Context, account, token string, budget int, interval time.Duration, logger *slog.Logger) (*API, error) {
	return newAPI(ctx, account, token, budget, interval, logger, http.DefaultTransport)
}

func newAPI(ctx context.Context, account, token string, budget int, interval time.Duration, logger *slog.Logger, transport http.RoundTripper) (*API, error) {
	if !apiID.MatchString(account) || token == "" || strings.ContainsAny(token, " \r\n\t") || budget < 1 || interval <= 0 {
		return nil, errors.New("invalid Cloudflare account token configuration")
	}
	if logger == nil {
		logger = slog.Default()
	}
	a := &API{logger: logger, account: account, token: token, budget: budget, client: accountClient(transport), gate: make(chan struct{}, 1), pending: make(map[string]time.Time)}
	if err := a.loadGroups(ctx); err != nil {
		return nil, err
	}
	if _, err := a.reconcile(ctx); err != nil {
		return nil, err
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				select {
				case a.gate <- struct{}{}:
					count, err := a.reconcile(ctx)
					if err == nil {
						logger.Info("Cloudflare token inventory", "managed", count, "budget", budget)
					}
					<-a.gate
					if err != nil && ctx.Err() == nil {
						logger.Warn("Cloudflare token cleanup failed", "error", err)
					}
				default: // Issue already reconciles.
				}
			}
		}
	}()
	return a, nil
}

type apiPolicy struct {
	Effect    string            `json:"effect"`
	Resources map[string]string `json:"resources"`
	Groups    []apiObjectID     `json:"permission_groups"`
}
type apiObjectID struct {
	ID string `json:"id"`
}

func (a *API) policies(requested []APIGrant) ([]apiPolicy, error) {
	if len(requested) == 0 {
		return nil, errAPIGrant
	}
	var policies []apiPolicy
	for _, g := range requested {
		if err := g.Validate(); err != nil {
			return nil, err
		}
		resource := accountScope + "." + a.account
		if g.Zone != "" {
			resource = zoneScope + "." + g.Zone
		}
		policy := apiPolicy{Effect: "allow", Resources: map[string]string{resource: "*"}}
		for _, p := range g.Permissions {
			id, ok := a.groups[apiGroupKey{p, g.scope()}]
			if !ok {
				return nil, errAPIGrant
			}
			policy.Groups = append(policy.Groups, apiObjectID{ID: id})
		}
		policies = append(policies, policy)
	}
	return policies, nil
}

type apiCreate struct {
	Name     string      `json:"name"`
	Expires  time.Time   `json:"expires_on"`
	Policies []apiPolicy `json:"policies"`
}
type apiCredential struct {
	Token   string    `json:"token"`
	Expires time.Time `json:"expires_at"`
}

// Compare effective pairs across policy ordering, splits and merges. A
// cross-product of two separately authorized resource/group pairs is broader.
func sameAPIPolicies(requested, returned []apiPolicy) bool {
	type pair struct{ resource, id string }
	pairs := func(policies []apiPolicy) map[pair]bool {
		result := make(map[pair]bool)
		for _, p := range policies {
			if p.Effect != "allow" || len(p.Resources) == 0 || len(p.Groups) == 0 {
				return nil
			}
			for resource, value := range p.Resources {
				if value != "*" {
					return nil
				}
				for _, g := range p.Groups {
					result[pair{resource, g.ID}] = true
				}
			}
		}
		return result
	}
	want := pairs(requested)
	return len(want) > 0 && maps.Equal(want, pairs(returned))
}

func (a *API) Issue(ctx context.Context, requested []APIGrant, ttl time.Duration) (any, error) {
	if ttl < time.Second || ttl > 24*time.Hour || ttl%time.Second != 0 {
		return nil, errAPIGrant
	}
	policies, err := a.policies(requested)
	if err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case a.gate <- struct{}{}:
	}
	defer func() { <-a.gate }()
	count, err := a.reconcile(ctx)
	if err != nil {
		return nil, err
	}
	if count >= a.budget {
		return nil, ErrLimited
	}
	expires := time.Now().UTC().Add(ttl).Truncate(time.Second)
	name := a.newName(expires)
	var out apiResponse[json.RawMessage]
	a.pending[name] = expires
	err = apiCall(a, ctx, http.MethodPost, "", apiCreate{name, expires, policies}, &out)
	if errors.Is(err, ErrLimited) {
		delete(a.pending, name)
		return nil, err
	}
	// Decode identity independently: even an invalid expiry or resource shape
	// must not prevent revocation of a confirmed, freshly created token.
	var identity struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err != nil || json.Unmarshal(out.Result, &identity) != nil || identity.Name != name || !apiID.MatchString(identity.ID) {
		// A lost response can mean a successful create. Never replay it.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if _, e := a.reconcile(cleanup); errors.Is(e, ErrLimited) {
			return nil, e
		}
		return nil, errAPI
	}
	var t struct {
		apiCreate
		Value  string `json:"value"`
		Status string `json:"status"`
	}
	if json.Unmarshal(out.Result, &t) != nil || t.Value == "" || t.Status != "active" || !t.Expires.Equal(expires) ||
		!expires.After(time.Now()) || !sameAPIPolicies(policies, t.Policies) {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := a.deleteToken(cleanup, identity.ID); err != nil {
			a.logger.Error("Failed to revoke rejected Cloudflare token", "token_id", identity.ID)
			return nil, err
		}
		delete(a.pending, name)
		return nil, errAPI
	}
	return apiCredential{t.Value, t.Expires}, nil
}

func accountClient(transport http.RoundTripper) *http.Client {
	return &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
