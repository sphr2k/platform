package forge

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

type cachedToken struct {
	value   string
	expires time.Time
}
type Upstream struct {
	registry name.Registry
	auth     authn.Authenticator
	client   http.RoundTripper
	tokens   map[string]cachedToken
	mu       sync.Mutex
}

func NewUpstream() (*Upstream, error) {
	user := os.Getenv("GHCR_USERNAME")
	if user == "" {
		user = "oauth2"
	}
	pat := os.Getenv("GHCR_PAT")
	if pat == "" {
		return nil, errors.New("GHCR_PAT environment variable is required")
	}
	host := os.Getenv("UPSTREAM_REGISTRY")
	if host == "" {
		host = "ghcr.io"
	}
	opts := []name.Option{}
	if os.Getenv("UPSTREAM_INSECURE") == "true" {
		if host != "127.0.0.1:5008" && host != "localhost:5008" {
			return nil, errors.New("insecure upstream is only supported for local smoke tests")
		}
		opts = append(opts, name.Insecure)
	}
	registry, err := name.NewRegistry(host, opts...)
	if err != nil {
		return nil, err
	}
	return &Upstream{registry: registry, auth: authn.FromConfig(authn.AuthConfig{Username: user, Password: pat}), client: http.DefaultTransport, tokens: map[string]cachedToken{}}, nil
}
func (u *Upstream) Token(ctx context.Context, op Operation) (string, error) {
	scopes := []string{}
	if !op.Root {
		acts := "pull"
		if op.Action == "push" {
			acts = "pull,push"
		}
		scopes = append(scopes, fmt.Sprintf("repository:%s:%s", op.Repo, acts))
		if op.MountFrom != "" {
			scopes = append(scopes, fmt.Sprintf("repository:%s:pull", op.MountFrom))
		}
	}
	key := strings.Join(scopes, "|")
	u.mu.Lock()
	defer u.mu.Unlock()
	if cached, ok := u.tokens[key]; ok && time.Now().Before(cached.expires) {
		return cached.value, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	challenge, err := transport.Ping(ctx, u.registry, u.client)
	if err != nil {
		return "", fmt.Errorf("registry ping: %w", err)
	}
	if strings.EqualFold(challenge.Scheme, "Basic") {
		return "", errors.New("unexpected Basic upstream auth; only bearer registries supported")
	}
	if !strings.EqualFold(challenge.Scheme, "Bearer") {
		return "", fmt.Errorf("upstream did not advertise Bearer auth: %q", challenge.Scheme)
	}
	tok, err := transport.Exchange(ctx, u.registry, u.auth, u.client, scopes, challenge)
	if err != nil {
		return "", fmt.Errorf("GHCR exchange: %w", err)
	}
	value := tok.Token
	if value == "" {
		value = tok.AccessToken
	}
	if value == "" {
		return "", errors.New("upstream returned no token")
	}
	ttl := 120 * time.Second
	if tok.ExpiresIn > 0 {
		ttl = time.Duration(tok.ExpiresIn) * time.Second
		if ttl > 10*time.Minute {
			ttl = 10 * time.Minute
		}
		if ttl > 30*time.Second {
			ttl -= 15 * time.Second
		}
	}
	u.tokens[key] = cachedToken{value: value, expires: time.Now().Add(ttl)}
	return value, nil
}
