package forge

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/sphr2k/forge/internal/forge/githubapp"
)

type STSHandler struct {
	oracle   oracleIssuer
	doppler  dopplerIssuer
	cf       *cloudflareBroker
	auth     *Auth
	issuer   githubapp.Issuer
	capacity chan struct{}
	log      *slog.Logger
	// timeout bounds a request from its first byte to its answer.
	timeout time.Duration
}

func NewSTSHandler(auth *Auth, issuer githubapp.Issuer, maxConcurrent int, logger *slog.Logger) *STSHandler {
	if maxConcurrent < 1 {
		maxConcurrent = 8
	}
	return &STSHandler{auth: auth, issuer: issuer, capacity: make(chan struct{}, maxConcurrent), log: logger, timeout: exchangeTimeout}
}

type apiError struct {
	Error string `json:"error"`
}

func errorJSON(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(apiError{Error: code})
}
func tokenFromHeader(h http.Header) (string, bool) {
	vals := h.Values("Authorization")
	if len(vals) != 1 {
		return "", false
	}
	p := strings.SplitN(vals[0], " ", 2)
	if len(p) != 2 || !strings.EqualFold(p[0], "Bearer") || p[1] == "" || strings.ContainsAny(p[1], " \t\r\n") || len(p[1]) > 16384 {
		return "", false
	}
	return p[1], true
}

// accessTokenHeader carries the access token of the same login as the bearer ID token. People's
// ID tokens are short-lived; the pair keeps the ID token's claims valid for the access token's lifetime.
const accessTokenHeader = "Forge-Access-Token"

// credentialsFromHeader returns the bearer ID token and the optional access token of the same login.
func credentialsFromHeader(h http.Header) (string, string, bool) {
	raw, ok := tokenFromHeader(h)
	if !ok {
		return "", "", false
	}
	vals := h.Values(accessTokenHeader)
	switch {
	case len(vals) == 0:
		return raw, "", true
	case len(vals) == 1 && vals[0] != "" && !strings.ContainsAny(vals[0], " \t\r\n") && len(vals[0]) <= 16384:
		return raw, vals[0], true
	}
	return "", "", false
}
func requestID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "unavailable"
	}
	return hex.EncodeToString(b)
}
func (h *STSHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	switch path := r.URL.Path; {
	case path == grantsPath:
		h.listGrants(w, r)
	case path == githubPath:
		h.exchange(w, r, h.githubExchange())
	case path == dopplerPath:
		h.exchange(w, r, h.dopplerExchange())
	case path == oraclePath:
		h.exchange(w, r, h.oracleExchange())
	case path == apiPath && r.Method == http.MethodDelete:
		h.revokeCloudflare(w, r)
	case path == apiPath || path == r2Path || strings.HasPrefix(path, r2ContainerPrefix):
		h.exchange(w, r, h.cloudflareExchange(path))
	default:
		errorJSON(w, http.StatusNotFound, "invalid_request")
	}
}
