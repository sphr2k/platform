package cloudflare

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	ErrLimited = errors.New("cloudflare rate or inventory limit reached")
	// ErrUnknownToken means that this process did not issue the token, or that it has already ended.
	ErrUnknownToken = errors.New("unknown Cloudflare API token")

	errAPI      = errors.New("cloudflare account token operation failed")
	errAPIGrant = errors.New("invalid Cloudflare API grant")
	apiID       = regexp.MustCompile("^[a-f0-9]{32}$")
)

const (
	accountScope = "com.cloudflare.api.account"
	zoneScope    = accountScope + ".zone"
)

type apiGroupKey struct{ name, scope string }

// APIBoundary limits the native groups available for delegation. It never grants access.
type APIBoundary struct {
	Account []string `yaml:"account"`
	Zone    []string `yaml:"zone"`
}

func (b APIBoundary) Validate() error {
	for _, names := range [][]string{b.Account, b.Zone} {
		for i, name := range names {
			if name == "" || strings.TrimSpace(name) != name || strings.ContainsAny(name, "*\r\n\t") || slices.Contains(names[:i], name) {
				return errAPIGrant
			}
			// Such a token could issue others with any permission and lifetime.
			if strings.Contains(strings.ToLower(name), "api tokens") {
				return errors.New("apiBoundary must not contain permissions for API tokens")
			}
		}
	}
	return nil
}

func (b APIBoundary) allows(name, scope string) bool {
	return scope == accountScope && slices.Contains(b.Account, name) || scope == zoneScope && slices.Contains(b.Zone, name)
}

func (b APIBoundary) Check(g APIGrant) error {
	if err := g.Validate(); err != nil {
		return err
	}
	for _, name := range g.Permissions {
		if !b.allows(name, g.scope()) {
			return errAPIGrant
		}
	}
	return nil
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
		if p == "" || strings.Contains(p, "*") || slices.Contains(g.Permissions[:i], p) {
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
	// issued maps the SHA-256 of a token to its issuedToken until it ends. A restart forgets it, then the token
	// lasts until it expires.
	issued sync.Map
}

type issuedToken struct {
	id, name string
	expires  time.Time
}

func NewAPI(ctx context.Context, boundary APIBoundary, account, token string, budget int, interval time.Duration, logger *slog.Logger) (*API, error) {
	return newAPI(ctx, boundary, account, token, budget, interval, logger, http.DefaultTransport)
}

func newAPI(ctx context.Context, boundary APIBoundary, account, token string, budget int, interval time.Duration, logger *slog.Logger, transport http.RoundTripper) (*API, error) {
	if !apiID.MatchString(account) || token == "" || strings.ContainsAny(token, " \r\n\t") || budget < 1 || interval <= 0 {
		return nil, errors.New("invalid Cloudflare account token configuration")
	}
	if logger == nil {
		logger = slog.Default()
	}
	a := &API{logger: logger, account: account, token: token, budget: budget, client: accountClient(transport), gate: make(chan struct{}, 1), pending: make(map[string]time.Time)}
	if err := a.loadGroups(ctx, boundary); err != nil {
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

// APICredential is one issued token. Its ID is not secret and identifies it in Cloudflare's audit log.
type APICredential struct {
	Token   string    `json:"token"`
	Expires time.Time `json:"expires_at"`
	ID      string    `json:"-"`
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
	a.issued.Store(sha256.Sum256([]byte(t.Value)), issuedToken{identity.ID, name, expires})
	return APICredential{t.Value, t.Expires, identity.ID}, nil
}

// Revoke deletes a token that this process issued and returns its ID. Only the holder knows the value. Tokens from
// elsewhere are unknown here, so a stranger's value causes no request to Cloudflare.
func (a *API) Revoke(ctx context.Context, value string) (string, error) {
	key := sha256.Sum256([]byte(value))
	if _, ok := a.issued.Load(key); !ok {
		return "", ErrUnknownToken
	}
	// A deletion during the inventory would make its pages inconsistent.
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case a.gate <- struct{}{}:
	}
	defer func() { <-a.gate }()
	found, ok := a.issued.Load(key)
	if !ok {
		return "", ErrUnknownToken
	}
	token := found.(issuedToken)
	if err := a.deleteToken(ctx, token.id); err != nil {
		return token.id, err
	}
	a.issued.Delete(key)
	delete(a.pending, token.name)
	return token.id, nil
}

func accountClient(transport http.RoundTripper) *http.Client {
	return &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
