package forge

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sphr2k/forge/internal/forge/cloudflare"
)

const (
	apiPath = "/v1/sts/cloudflare/token"
	r2Path  = "/v1/sts/cloudflare/r2"
	// r2ContainerPrefix precedes BUCKET/PREFIX/ in the endpoint that AWS SDKs load container credentials from.
	// They send a GET with the bare identity token, keep only the path of the URL and refresh before expiry.
	// https://docs.aws.amazon.com/sdkref/latest/guide/feature-container-credentials.html
	r2ContainerPrefix = r2Path + "/"
	// r2ContainerTTL lets running workloads survive a Forge outage. The grants or r2MaxTTL can lower it.
	r2ContainerTTL = 12 * time.Hour
)

type containerCredentials struct {
	AccessKeyID     string    `json:"AccessKeyId"`
	SecretAccessKey string    `json:"SecretAccessKey"`
	Token           string    `json:"Token"`
	Expiration      time.Time `json:"Expiration"`
}

// containerRequest reads the only two parameters an SDK can send. Policy decides the actions and the lifetime.
func containerRequest(target string, cfg *CloudflareConfig) exchangeRequest {
	bucket, prefix, _ := strings.Cut(target, "/")
	return exchangeRequest{Account: cfg.Account, R2: &cloudflare.R2Grant{Bucket: bucket, Prefix: prefix}}
}

// containerScope returns every action the principals may use on the requested path, and the longest session
// that all grants behind these actions allow.
func (a *Auth) containerScope(ids []string, requested cloudflare.R2Grant) ([]string, time.Duration) {
	var grants []cloudflare.R2Grant
	ttl := r2ContainerTTL
	for _, g := range a.held(r2Grants{}, ids) {
		held := g.Cloudflare.R2.Grants()
		if len(cloudflare.CoveredR2Actions(held, requested.Bucket, requested.Prefix)) > 0 {
			grants = append(grants, held...)
			ttl = min(ttl, a.cloudflare.r2Lifetime(g.Cloudflare.R2))
		}
	}
	return cloudflare.CoveredR2Actions(grants, requested.Bucket, requested.Prefix), ttl
}

type CloudflareConfig struct {
	APIBoundary cloudflare.APIBoundary `yaml:"apiBoundary"`
	Account     string                 `yaml:"account"`
	DefaultTTL  time.Duration          `yaml:"defaultTTL"`
	MaxTTL      time.Duration          `yaml:"maxTTL"`
	// R2DefaultTTL is the lifetime of an R2 session without ttl_seconds (default five minutes).
	// R2MaxTTL is the longest R2 session (default 24 hours, at most Cloudflare's seven days). A grant can lower it.
	R2DefaultTTL    time.Duration `yaml:"r2DefaultTTL"`
	R2MaxTTL        time.Duration `yaml:"r2MaxTTL"`
	CleanupInterval time.Duration `yaml:"cleanupInterval"`
	TokenBudget     int           `yaml:"tokenBudget"`
	Concurrent      int           `yaml:"concurrent"`
	PerMinute       int           `yaml:"perMinute"`
}

func (c *CloudflareConfig) validate() error {
	if err := c.APIBoundary.Validate(); err != nil {
		return err
	}
	if c.DefaultTTL == 0 {
		c.DefaultTTL = 15 * time.Minute
	}
	if c.MaxTTL == 0 {
		c.MaxTTL = time.Hour
	}
	if c.R2MaxTTL == 0 {
		c.R2MaxTTL = cloudflare.R2DefaultMaxTTL
	}
	if c.R2DefaultTTL == 0 {
		c.R2DefaultTTL = min(cloudflare.R2DefaultTTL, c.R2MaxTTL)
	}
	if c.CleanupInterval == 0 {
		c.CleanupInterval = 5 * time.Minute
	}
	if c.TokenBudget == 0 {
		c.TokenBudget = 100
	}
	if c.Concurrent == 0 {
		c.Concurrent = 8
	}
	if c.PerMinute == 0 {
		c.PerMinute = 20
	}
	if !regexp.MustCompile("^[0-9a-f]{32}$").MatchString(c.Account) ||
		c.DefaultTTL < time.Second || c.DefaultTTL > c.MaxTTL || c.DefaultTTL%time.Second != 0 ||
		c.MaxTTL > 24*time.Hour || c.CleanupInterval < time.Second || c.TokenBudget < 1 ||
		c.R2DefaultTTL < time.Second || c.R2DefaultTTL > c.R2MaxTTL || c.R2DefaultTTL%time.Second != 0 ||
		c.R2MaxTTL > cloudflare.R2Limit || c.R2MaxTTL%time.Second != 0 ||
		c.Concurrent < 1 || c.Concurrent > 1024 || c.PerMinute < 1 {
		return errors.New("invalid Cloudflare account or limits")
	}
	return nil
}

// r2Lifetime is the longest session of a grant.
func (c *CloudflareConfig) r2Lifetime(p *cloudflare.R2Policy) time.Duration {
	return cmp.Or(p.MaxTTL, c.R2MaxTTL)
}

type CloudflareGrant struct {
	API *cloudflare.APIGrant `yaml:"api,omitempty"`
	R2  *cloudflare.R2Policy `yaml:"r2,omitempty"`
}

// apiGrants allow Cloudflare API tokens.
type apiGrants struct{}

func (apiGrants) in(g GrantConfig) bool { return g.Cloudflare != nil && g.Cloudflare.API != nil }

func (apiGrants) validate(g GrantConfig, issuer IssuerConfig, a *Auth) error {
	if a.cloudflare == nil || !issuer.allows(apiUsage) {
		return errGrantUsage
	}
	return a.cloudflare.APIBoundary.Check(*g.Cloudflare.API)
}

func (apiGrants) readOnly(g GrantConfig) bool {
	return !slices.ContainsFunc(g.Cloudflare.API.Permissions, func(permission string) bool { return !strings.HasSuffix(permission, " Read") })
}

func (apiGrants) covers(_ *Auth, held []GrantConfig, request any) bool {
	q, ok := request.(exchangeRequest)
	return ok && cloudflare.CoversAPI(heldAPI(held), q.API)
}

// list puts all grants into one request, because they fit into one token.
func (apiGrants) list(a *Auth, held []GrantConfig) []heldGrant {
	if len(held) == 0 {
		return nil
	}
	return []heldGrant{{apiUsage, exchangeRequest{Account: a.cloudflare.Account, TTL: seconds(a.cloudflare.MaxTTL), API: heldAPI(held)}}}
}

func heldAPI(held []GrantConfig) []cloudflare.APIGrant {
	grants := make([]cloudflare.APIGrant, len(held))
	for i, g := range held {
		grants[i] = *g.Cloudflare.API
	}
	return grants
}

// r2Grants allow temporary R2 credentials.
type r2Grants struct{}

func (r2Grants) in(g GrantConfig) bool { return g.Cloudflare != nil && g.Cloudflare.R2 != nil }

func (r2Grants) validate(g GrantConfig, issuer IssuerConfig, a *Auth) error {
	r2 := g.Cloudflare.R2
	if a.cloudflare == nil || !issuer.allows(r2Usage) {
		return errGrantUsage
	}
	if (r2.AnyBucket() || r2.AnyKey()) && !issuer.People {
		return errors.New("an R2 wildcard or bucket-wide grant requires an issuer with people: true")
	}
	if r2.MaxTTL < 0 || r2.MaxTTL > a.cloudflare.R2MaxTTL || r2.MaxTTL%time.Second != 0 {
		return errors.New("the maxTTL of an R2 grant must be whole seconds and at most r2MaxTTL")
	}
	return r2.Validate()
}

func (r2Grants) readOnly(g GrantConfig) bool {
	return !slices.ContainsFunc(g.Cloudflare.R2.Actions, func(action string) bool {
		return action != "GetObject" && action != "HeadObject" && action != "ListObjectsV2"
	})
}

// covers counts only grants that allow the requested lifetime.
func (r2Grants) covers(a *Auth, held []GrantConfig, request any) bool {
	q, ok := request.(exchangeRequest)
	if !ok || q.R2 == nil || q.TTL == nil {
		return false
	}
	var grants []cloudflare.R2Grant
	for _, g := range held {
		if *q.TTL <= int64(a.cloudflare.r2Lifetime(g.Cloudflare.R2)/time.Second) {
			grants = append(grants, g.Cloudflare.R2.Grants()...)
		}
	}
	return cloudflare.CoversR2(grants, *q.R2)
}

// list leaves out the wildcard, because a request names its bucket.
func (r2Grants) list(a *Auth, held []GrantConfig) []heldGrant {
	var listed []heldGrant
	for _, g := range held {
		if g.Cloudflare.R2.AnyBucket() {
			continue
		}
		for _, r2 := range g.Cloudflare.R2.Grants() {
			listed = append(listed, heldGrant{r2Usage, exchangeRequest{Account: a.cloudflare.Account, TTL: seconds(g.Cloudflare.R2.MaxTTL), R2: &r2}})
		}
	}
	return listed
}

type apiIssuer interface {
	Issue(context.Context, []cloudflare.APIGrant, time.Duration) (any, error)
	Revoke(ctx context.Context, token string) (id string, err error)
}
type cloudflareBroker struct {
	api      apiIssuer
	r2       *cloudflare.R2
	capacity chan struct{}
	mu       sync.Mutex
	reset    time.Time
	counts   map[string]int
}

// ConfigureCloudflare runs before the public listener starts. An enabled
// Cloudflare account must have a verified root even before the first grant.
func (h *STSHandler) ConfigureCloudflare(ctx context.Context) error {
	cfg := h.auth.cloudflare
	if cfg == nil {
		return nil
	}
	token := os.Getenv("CLOUDFLARE_API_TOKEN")
	r2, err := cloudflare.R2FromToken(ctx, cfg.Account, token)
	if err != nil {
		return err
	}
	b := &cloudflareBroker{r2: r2, capacity: make(chan struct{}, cfg.Concurrent)}
	if slices.ContainsFunc(h.auth.grants, apiGrants{}.in) {
		b.api, err = cloudflare.NewAPI(ctx, cfg.APIBoundary, cfg.Account, token, cfg.TokenBudget, cfg.CleanupInterval, h.log)
		if err != nil {
			return err
		}
	}
	h.cf = b
	return nil
}

func (b *cloudflareBroker) allow(ids []string, limit int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now := time.Now(); !now.Before(b.reset) {
		b.reset = now.Add(time.Minute)
		b.counts = make(map[string]int)
	}
	for _, id := range ids {
		if b.counts[id] >= limit {
			return false
		}
	}
	for _, id := range ids {
		b.counts[id]++
	}
	return true
}

type exchangeRequest struct {
	Account string                `json:"account"`
	TTL     *int64                `json:"ttl_seconds,omitempty"`
	API     []cloudflare.APIGrant `json:"api,omitempty"`
	R2      *cloudflare.R2Grant   `json:"r2,omitempty"`
}

// lifetime checks the request and returns the lifetime it asks for, or the default.
func (q *exchangeRequest) lifetime(cfg *CloudflareConfig, usage string) (time.Duration, bool) {
	if q.Account != cfg.Account {
		return 0, false
	}
	ttl, maxTTL := cfg.DefaultTTL, cfg.MaxTTL
	if usage == r2Usage {
		ttl, maxTTL = cfg.R2DefaultTTL, cfg.R2MaxTTL
	}
	if q.TTL != nil {
		if *q.TTL <= 0 || *q.TTL > int64(maxTTL/time.Second) {
			return 0, false
		}
		ttl = time.Duration(*q.TTL) * time.Second
	}
	if usage == r2Usage {
		return ttl, q.API == nil && q.R2 != nil && q.R2.Validate() == nil
	}
	if q.R2 != nil || len(q.API) == 0 {
		return 0, false
	}
	for _, g := range q.API {
		if cfg.APIBoundary.Check(g) != nil {
			return 0, false
		}
	}
	return ttl, true
}

func (h *STSHandler) cloudflareExchange(path string) *exchange {
	b, cfg := h.cf, h.auth.cloudflare
	if b == nil || path == apiPath && b.api == nil || path != apiPath && b.r2 == nil {
		return nil
	}
	x := &exchange{endpoint: endpoint{event: "forge.cloudflare.exchange", usage: r2Usage}, grants: r2Grants{}, capacity: b.capacity}
	if path == apiPath {
		x.usage, x.grants = apiUsage, apiGrants{}
	}
	target, container := strings.CutPrefix(path, r2ContainerPrefix)
	if container {
		x.method, x.bare = http.MethodGet, true
	}
	x.read = func(decode func(any) bool, c *caller) (any, issueFunc, *refusal) {
		var q exchangeRequest
		var ttl time.Duration
		if container {
			q = containerRequest(target, cfg)
			q.R2.Actions, ttl = h.auth.containerScope(c.principals, *q.R2)
		} else {
			valid := decode(&q)
			if valid {
				ttl, valid = q.lifetime(cfg, x.usage)
			}
			if !valid {
				return nil, nil, invalidRequest
			}
		}
		effective := int64(ttl / time.Second)
		q.TTL = &effective
		return q, func(ctx context.Context) (any, string, *refusal) {
			if !b.allow(c.principals, cfg.PerMinute) {
				return nil, "", rateLimited
			}
			var issued any
			var err error
			if x.usage == apiUsage {
				issued, err = b.api.Issue(ctx, q.API, ttl)
			} else {
				issued, err = b.r2.Issue(*q.R2, ttl)
			}
			if errors.Is(err, cloudflare.ErrLimited) {
				return nil, "", rateLimited
			}
			if err != nil || issued == nil {
				return nil, "", &refusal{status: http.StatusBadGateway, code: "cloudflare_upstream_error"}
			}
			switch credential := issued.(type) {
			case cloudflare.APICredential:
				return credential, credential.ID, nil
			case cloudflare.R2Credentials:
				if container {
					return containerCredentials{credential.AccessKeyID, credential.SecretAccessKey, credential.SessionToken, credential.ExpiresAt}, "", nil
				}
			}
			return issued, "", nil
		}, nil
	}
	return x
}

// revokeCloudflare ends an issued API token before it expires. The token itself is the proof, as in GitHub's
// DELETE /installation/token: the job's identity may have expired by then.
func (h *STSHandler) revokeCloudflare(w http.ResponseWriter, r *http.Request) {
	if h.cf == nil || h.cf.api == nil {
		errorJSON(w, http.StatusNotFound, "invalid_request")
		return
	}
	started := time.Now()
	outcome, tokenID := "invalid_identity", ""
	defer func() {
		h.log.Info("audit", "event", "forge.cloudflare.revoke", "request_id", requestID(), "token_id", tokenID, "outcome", outcome, "duration_ms", time.Since(started).Milliseconds())
		measure("forge.cloudflare.revoke", outcome, started)
	}()
	token, ok := tokenFromHeader(r.Header)
	if !ok {
		errorJSON(w, http.StatusUnauthorized, outcome)
		return
	}
	// A cancelled job may not wait for the answer.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
	defer cancel()
	var err error
	tokenID, err = h.cf.api.Revoke(ctx, token)
	switch {
	case errors.Is(err, cloudflare.ErrUnknownToken):
		outcome = "unknown_token"
		errorJSON(w, http.StatusNotFound, outcome)
	case errors.Is(err, cloudflare.ErrLimited):
		outcome = "rate_limited"
		w.Header().Set("Retry-After", "60")
		errorJSON(w, http.StatusTooManyRequests, outcome)
	case err != nil:
		outcome = "cloudflare_upstream_error"
		errorJSON(w, http.StatusBadGateway, outcome)
	default:
		outcome = "revoked"
		w.WriteHeader(http.StatusNoContent)
	}
}
