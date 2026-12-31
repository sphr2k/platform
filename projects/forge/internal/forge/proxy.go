package forge

import (
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

// registryProxy authenticates and authorizes registry operations before any
// bytes reach GHCR; bodies are streamed by Go's ReverseProxy and are never
// collected in the auth process.
func registryProxy(auth *Auth, upstream *Upstream, publicURL string, log *slog.Logger) http.Handler {
	registry := upstream.registry.RegistryStr()
	base := &url.URL{Scheme: httpsScheme, Host: registry}
	origin, _ := url.Parse(publicURL)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		c := &caller{outcome: "delivery_failed"}
		defer func() { c.audit(log, endpoint{event: "forge.registry.operation", usage: "oci"}, started) }()
		fail := func(status int, code, message string) {
			c.outcome = code
			if status == http.StatusUnauthorized {
				w.Header().Set("WWW-Authenticate", `Basic realm="forge"`)
			}
			http.Error(w, message, status)
		}
		op, err := ParseOperation(r.Method, r.URL.EscapedPath(), r.URL.RawQuery)
		if err != nil {
			fail(http.StatusForbidden, "invalid_request", "unsupported OCI request")
			return
		}
		credential, err := decodeOCIIdentity(r.Header)
		if err != nil {
			fail(http.StatusUnauthorized, "invalid_identity", "OIDC credential required")
			return
		}
		ctx := r.Context()
		identity, err := auth.VerifyFor(ctx, credential, "oci")
		if err != nil {
			fail(http.StatusUnauthorized, "invalid_identity", "invalid OIDC identity")
			return
		}
		c.principals = auth.PrincipalIDs(ctx, identity)
		if !op.Root {
			if !auth.Allowed(ctx, identity, op.Repo, op.Action) ||
				op.MountFrom != "" && !auth.Allowed(ctx, identity, op.MountFrom, pullAction) {
				fail(http.StatusForbidden, "permission_denied", "operation denied by policy")
				return
			}
			c.authorized = registryAccess{op.Repo, op.Action, op.MountFrom}
		}
		bearer, err := upstream.Token(ctx, op)
		if err != nil {
			fail(http.StatusServiceUnavailable, "oci_unavailable", "upstream auth unavailable")
			return
		}
		failed := false
		proxy := &httputil.ReverseProxy{
			Transport: upstream.client,
			Rewrite: func(p *httputil.ProxyRequest) {
				// Nothing of the client's address reaches the registry, only the parsed operation.
				p.Out.URL = op.target()
				p.SetURL(base)
				p.Out.Host = registry
				// The identity must never reach the registry. This replaces it.
				p.Out.Header.Set("Authorization", "Bearer "+bearer)
				p.Out.Header.Del("Proxy-Authorization")
			},
			ModifyResponse: func(resp *http.Response) error {
				for _, name := range []string{"Location", "Link"} {
					if v := resp.Header.Get(name); v != "" {
						resp.Header.Set(name, normalizeRegistryURL(v, registry, origin))
					}
				}
				return nil
			},
			ErrorHandler: func(http.ResponseWriter, *http.Request, error) {
				failed = true
				fail(http.StatusBadGateway, "oci_upstream_error", "OCI upstream unavailable")
			},
		}
		proxy.ServeHTTP(w, r)
		if !failed {
			c.outcome = "allowed"
		}
	})
}

// registryAccess is what the audit event says about an authorized operation.
type registryAccess struct {
	Repository string `json:"repository"`
	Action     string `json:"action"`
	MountFrom  string `json:"mount_from,omitempty"`
}

// NewHTTPHandler is the sole public Forge HTTP listener. Without an upstream
// there is no registry proxy and /v2/ does not exist.
func NewHTTPHandler(auth *Auth, upstream *Upstream, sts http.Handler, publicURL string, log *slog.Logger) http.Handler {
	var oci http.Handler
	if upstream != nil {
		oci = registryProxy(auth, upstream, publicURL, log)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health/live" || r.URL.Path == "/health/ready":
			if r.Method != http.MethodGet {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
		case r.URL.Path == githubPath || r.URL.Path == apiPath || r.URL.Path == r2Path || strings.HasPrefix(r.URL.Path, r2ContainerPrefix) || r.URL.Path == dopplerPath || r.URL.Path == oraclePath || r.URL.Path == grantsPath:
			sts.ServeHTTP(w, r)
		case oci != nil && strings.HasPrefix(r.URL.Path, "/v2/"):
			oci.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	})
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

func decodeOCIIdentity(h http.Header) (string, error) {
	values := h.Values("Authorization")
	if len(values) != 1 || len(values[0]) > 16384 {
		return "", errors.New("invalid authorization header")
	}
	parts := strings.SplitN(values[0], " ", 2)
	if len(parts) != 2 || parts[1] == "" || strings.ContainsAny(parts[1], " \t\r\n") {
		return "", errors.New("missing credential")
	}
	switch strings.ToLower(parts[0]) {
	case "bearer":
		return parts[1], nil
	case "basic":
		raw, err := base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			return "", err
		}
		user, token, ok := strings.Cut(string(raw), ":")
		if !ok || user != "oidc" || token == "" || strings.ContainsAny(token, " \t\r\n") {
			return "", errors.New("invalid Basic identity")
		}
		return token, nil
	default:
		return "", errors.New("unsupported auth scheme")
	}
}
