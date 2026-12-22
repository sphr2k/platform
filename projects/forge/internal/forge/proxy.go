package forge

import (
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
)

// NewHTTPHandler is the sole public Forge HTTP listener. Registry operations
// are authenticated/authorized before any bytes reach GHCR; bodies are streamed
// by Go's ReverseProxy and are never collected in the auth process.
func NewHTTPHandler(auth *Auth, upstream *Upstream, sts http.Handler, publicURL string, log *slog.Logger) http.Handler {
	registry := upstream.registry.RegistryStr()
	scheme := "https"
	if strings.HasPrefix(registry, "127.0.0.1:5008") || strings.HasPrefix(registry, "localhost:5008") {
		if strings.EqualFold(strings.TrimSpace(publicURL), "http://127.0.0.1:8080") || strings.EqualFold(strings.TrimSpace(publicURL), "http://localhost:8080") {
			scheme = "http" // only for the isolated local Forge smoke
		}
	}
	base := &url.URL{Scheme: scheme, Host: registry}
	origin, _ := url.Parse(publicURL)
	reverse := &httputil.ReverseProxy{
		Transport: upstream.client,
		Rewrite: func(p *httputil.ProxyRequest) {
			// External Location and Host are never trusted for upstream routing.
			p.SetURL(base)
			p.Out.Host = registry
			p.Out.Header.Del("Proxy-Authorization")
			// Authentication is injected only after VerifiedIdentity and grant checks.
			// The JWT itself is *never* allowed to cross the upstream boundary.
		},
		ModifyResponse: func(resp *http.Response) error {
			for _, name := range []string{"Location", "Link"} {
				if v := resp.Header.Get(name); v != "" {
					resp.Header.Set(name, normalizeRegistryURL(v, registry, origin))
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Error("OCI upstream failure", "method", r.Method, "status", 502)
			http.Error(w, "OCI upstream unavailable", http.StatusBadGateway)
		},
	}
	// The request bearer must not be cloned into the reverse proxy before
	// authentication; the handler below explicitly replaces it after the
	// upstream token exchange.
	oci := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op, err := ParseOperation(r.Method, r.URL.EscapedPath()+rawQuerySuffix(r.URL.RawQuery))
		if err != nil {
			http.Error(w, "unsupported OCI request", http.StatusForbidden)
			return
		}
		credential, access, err := decodeOCIIdentity(r.Header)
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Basic realm="forge"`)
			http.Error(w, "OIDC credential required", http.StatusUnauthorized)
			return
		}
		ctx := r.Context()
		identity, err := auth.VerifyFor(ctx, credential, access, "oci")
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Basic realm="forge"`)
			http.Error(w, "invalid OIDC identity", http.StatusUnauthorized)
			return
		}
		if !op.Root {
			if !auth.Allowed(ctx, identity, op.Repo, op.Action) ||
				op.MountFrom != "" && !auth.Allowed(ctx, identity, op.MountFrom, "pull") {
				http.Error(w, "operation denied by policy", http.StatusForbidden)
				return
			}
		}
		bearer, err := upstream.Token(ctx, op)
		if err != nil {
			log.Warn("OCI upstream auth unavailable", "repo", op.Repo, "action", op.Action)
			http.Error(w, "upstream auth unavailable", http.StatusServiceUnavailable)
			return
		}
		clean := r.Clone(ctx)
		clean.Header = r.Header.Clone()
		clean.Header.Set("Authorization", "Bearer "+bearer)
		clean.Header.Del("Proxy-Authorization")
		clean.Header.Del(accessTokenHeader)
		// Do not accept client-supplied forwarding headers.
		clean.Header.Del("Forwarded")
		clean.Header.Del("X-Forwarded-For")
		clean.Header.Del("X-Forwarded-Host")
		clean.Header.Del("X-Forwarded-Proto")
		reverse.ServeHTTP(w, clean)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health/live" || r.URL.Path == "/health/ready":
			if r.Method != http.MethodGet {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
		case r.URL.Path == "/v1/sts/github/token" || r.URL.Path == apiPath || r.URL.Path == r2Path || r.URL.Path == dopplerPath:
			sts.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/v2/"):
			oci.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

func rawQuerySuffix(query string) string {
	if query != "" {
		return "?" + query
	}
	return ""
}

// normalizeRegistryURL keeps upload sessions and OCI Link references relative
// to the logical registry origin. GHCR CDN signed redirects remain untouched.
func normalizeRegistryURL(value, upstream string, public *url.URL) string {
	if strings.HasPrefix(value, "/v2/") {
		return value
	}
	replace := func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil || u.User != nil || !strings.HasPrefix(u.Path, "/v2/") {
			return raw
		}
		if u.Host != upstream && (public == nil || u.Host != public.Host) {
			return raw
		}
		if u.Scheme != "https" && u.Scheme != "http" {
			return raw
		}
		// Preserve opaque query/percent encoding verbatim and never drop upload UUID.
		return u.RequestURI()
	}
	if strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "http://") {
		return replace(value)
	}
	// OCI Link headers carry URLs inside angle brackets and may be comma separated.
	if strings.Contains(value, "<") {
		var out strings.Builder
		for {
			start := strings.IndexByte(value, '<')
			if start < 0 {
				out.WriteString(value)
				break
			}
			end := strings.IndexByte(value[start+1:], '>')
			if end < 0 {
				out.WriteString(value)
				break
			}
			end += start + 1
			out.WriteString(value[:start+1])
			out.WriteString(replace(value[start+1 : end]))
			out.WriteByte('>')
			value = value[end+1:]
		}
		return out.String()
	}
	return value
}

// decodeOCIIdentity returns the ID token and, for Google logins, the access token of the same login.
// Container clients only have a password, so it holds both as "<ID token>:<access token>".
func decodeOCIIdentity(h http.Header) (string, string, error) {
	values := h.Values("Authorization")
	if len(values) != 1 || len(values[0]) > 16384 {
		return "", "", errors.New("invalid authorization header")
	}
	parts := strings.SplitN(values[0], " ", 2)
	if len(parts) != 2 || parts[1] == "" || strings.ContainsAny(parts[1], " \t\r\n") {
		return "", "", errors.New("missing credential")
	}
	switch strings.ToLower(parts[0]) {
	case "bearer":
		return parts[1], "", nil
	case "basic":
		raw, err := base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			return "", "", err
		}
		user, token, ok := strings.Cut(string(raw), ":")
		if !ok || user != "oidc" || token == "" || strings.ContainsAny(token, " \t\r\n") {
			return "", "", errors.New("invalid Basic identity")
		}
		id, access, pair := strings.Cut(token, ":")
		if id == "" || pair && access == "" {
			return "", "", errors.New("invalid Basic identity")
		}
		return id, access, nil
	default:
		return "", "", errors.New("unsupported auth scheme")
	}
}
