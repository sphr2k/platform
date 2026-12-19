package doppler

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	MaxTTL      = 5 * time.Minute
	MaxCapacity = 49

	createURL       = "https://api.doppler.com/v3/configs/config/tokens"
	requestTimeout  = 10 * time.Second
	expiryGrace     = 30 * time.Second
	defaultCooldown = time.Second
	maxResponse     = 64 << 10
)

var (
	ErrInvalidRequest = errors.New("invalid Doppler issuance request")
	ErrCapacity       = errors.New("doppler issuance capacity exhausted")
	ErrQuota          = errors.New("doppler workplace token quota exhausted")
	ErrRateLimited    = errors.New("doppler issuance rate limited")
	ErrUpstream       = errors.New("doppler issuance failed")
	ErrState          = errors.New("doppler issuance state unavailable")

	scopePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)
	quotaPattern = regexp.MustCompile(`Your workplace has reached its limit of [0-9]+ service tokens`)
)

type Provider struct {
	issuerToken string
	statePath   string
	capacity    int
	client      *http.Client
	now         func() time.Time
}

type Credential struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

type createRequest struct {
	Project  string `json:"project"`
	Config   string `json:"config"`
	Name     string `json:"name"`
	ExpireAt int64  `json:"expire_at"`
	Access   string `json:"access"`
}

type createResponse struct {
	Token *struct {
		Name      string    `json:"name"`
		Key       string    `json:"key"`
		Project   string    `json:"project"`
		Config    string    `json:"config"`
		Access    string    `json:"access"`
		ExpiresAt time.Time `json:"expires_at"`
	} `json:"token"`
}

func New(issuerToken, statePath string, capacity int, client *http.Client) (*Provider, error) {
	if issuerToken == "" || strings.ContainsAny(issuerToken, " \t\r\n") || statePath == "" ||
		capacity < 1 || capacity > MaxCapacity {
		return nil, ErrInvalidRequest
	}
	var restrictedClient http.Client
	if client != nil {
		restrictedClient = *client
	}
	restrictedClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	restrictedClient.Jar = nil
	if restrictedClient.Timeout <= 0 || restrictedClient.Timeout > requestTimeout {
		restrictedClient.Timeout = requestTimeout
	}
	p := &Provider{issuerToken, statePath, capacity, &restrictedClient, time.Now}
	if err := p.initialize(); err != nil {
		return nil, err
	}
	return p, nil
}

func ValidScope(project, config string) bool {
	return scopePattern.MatchString(project) && scopePattern.MatchString(config)
}

func (p *Provider) Issue(ctx context.Context, project, config string, ttl time.Duration) (Credential, error) {
	if !ValidScope(project, config) || ttl < time.Second || ttl > MaxTTL || ttl%time.Second != 0 {
		return Credential{}, ErrInvalidRequest
	}
	name := "forge-" + rand.Text()
	expires, err := p.reserve(ctx, name, ttl)
	if err != nil {
		return Credential{}, err
	}
	if !expires.After(p.now()) {
		return Credential{}, ErrInvalidRequest
	}
	payload := createRequest{Project: project, Config: config, Name: name, ExpireAt: expires.Unix(), Access: "read"}
	// The reservation is already durable. Ambiguous failures keep it through
	// the requested expiry, even if the request reached Doppler before a crash.
	return p.create(ctx, payload, expires)
}

func (p *Provider) create(ctx context.Context, payload createRequest, expires time.Time) (Credential, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return Credential{}, ErrUpstream
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, createURL, bytes.NewReader(data))
	if err != nil {
		return Credential{}, ErrUpstream
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+p.issuerToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	res, err := p.client.Do(req)
	if err != nil {
		return Credential{}, ErrUpstream
	}
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode == http.StatusTooManyRequests {
		now := p.now()
		delay := parseRetryAfter(res.Header.Get("Retry-After"), now)
		if err := p.updateReservation(payload.Name, true, now.Add(delay), time.Time{}); err != nil {
			return Credential{}, err
		}
		return Credential{}, rateLimit{delay}
	}

	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || len(body) > maxResponse {
		return Credential{}, ErrUpstream
	}
	if res.StatusCode == http.StatusBadRequest && quotaPattern.Match(body) {
		if err := p.updateReservation(payload.Name, true, time.Time{}, time.Time{}); err != nil {
			return Credential{}, err
		}
		return Credential{}, ErrQuota
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return Credential{}, ErrUpstream
	}

	var out createResponse
	if err := json.Unmarshal(body, &out); err != nil || out.Token == nil {
		return Credential{}, ErrUpstream
	}
	token := out.Token
	if token.ExpiresAt.IsZero() || token.ExpiresAt.After(expires) {
		// If Doppler explicitly reports an unexpected lifetime, keep counting
		// the token for that lifetime. Unexpiring tokens require revocation
		// before an operator can clear their reservation.
		holdUntil := token.ExpiresAt.Add(expiryGrace)
		if token.ExpiresAt.IsZero() {
			holdUntil = time.Time{}
		}
		if err := p.updateReservation(payload.Name, false, time.Time{}, holdUntil); err != nil {
			return Credential{}, err
		}
		return Credential{}, ErrUpstream
	}
	if token.Name != payload.Name || token.Key == "" || token.Key == p.issuerToken ||
		strings.ContainsAny(token.Key, " \t\r\n") || token.Access != payload.Access ||
		token.Project != payload.Project || token.Config != payload.Config || !token.ExpiresAt.After(p.now()) {
		return Credential{}, ErrUpstream
	}
	return Credential{Token: token.Key, ExpiresAt: token.ExpiresAt}, nil
}

type rateLimit struct {
	delay time.Duration
}

func (e rateLimit) Error() string { return ErrRateLimited.Error() }
func (e rateLimit) Unwrap() error { return ErrRateLimited }

func RetryAfter(err error) time.Duration {
	var limited rateLimit
	if errors.As(err, &limited) {
		return limited.delay
	}
	return 0
}

func parseRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if seconds, err := strconv.ParseUint(value, 10, 64); err == nil {
		const maxSeconds = uint64((1<<63 - 1) / time.Second)
		return time.Duration(min(seconds, maxSeconds)) * time.Second
	}
	if until, err := http.ParseTime(value); err == nil {
		return max(until.Sub(now), 0)
	}
	return defaultCooldown
}
