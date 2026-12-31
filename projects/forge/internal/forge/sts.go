package forge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/go-github/v94/github"
	"github.com/sphr2k/forge/internal/forge/domain"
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
}

func NewSTSHandler(auth *Auth, issuer githubapp.Issuer, maxConcurrent int, logger *slog.Logger) *STSHandler {
	if maxConcurrent < 1 {
		maxConcurrent = 8
	}
	return &STSHandler{auth: auth, issuer: issuer, capacity: make(chan struct{}, maxConcurrent), log: logger}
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
	if r.URL.Path == grantsPath {
		h.listGrants(w, r)
		return
	}
	if r.URL.Path == oraclePath {
		h.exchangeOracle(w, r)
		return
	}
	if r.URL.Path == dopplerPath {
		h.exchangeDoppler(w, r)
		return
	}
	if r.URL.Path == apiPath && r.Method == http.MethodDelete {
		h.revokeCloudflare(w, r)
		return
	}
	if r.URL.Path == apiPath || r.URL.Path == r2Path || strings.HasPrefix(r.URL.Path, r2ContainerPrefix) {
		h.exchangeCloudflare(w, r)
		return
	}
	if r.URL.Path == "/health/live" || r.URL.Path == "/health/ready" {
		if r.Method != http.MethodGet {
			errorJSON(w, 405, "invalid_request")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
		return
	}
	if r.URL.Path != "/v1/sts/github/token" || r.Method != http.MethodPost {
		errorJSON(w, 404, "invalid_request")
		return
	}
	started := time.Now()
	id := requestID()
	outcome := "invalid_request"
	principal := "unknown"
	var req domain.TokenRequest
	var auditedScope any
	var auditedPermissions any
	defer func() {
		h.log.Info("audit", "event", "forge.sts.exchange", "request_id", id, "principal", principal,
			"scope", auditedScope, "permissions", auditedPermissions, "outcome", outcome, "duration_ms", time.Since(started).Milliseconds())
	}()
	if h.issuer == nil {
		outcome = "github_unavailable"
		errorJSON(w, 503, outcome)
		return
	}
	if len(r.Header.Values("Content-Type")) != 1 || !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		errorJSON(w, 400, outcome)
		return
	}
	raw, access, ok := credentialsFromHeader(r.Header)
	if !ok {
		outcome = "invalid_identity"
		errorJSON(w, 401, outcome)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	ident, err := h.auth.VerifyPair(ctx, raw, access, "sts")
	if err != nil {
		outcome = "invalid_identity"
		errorJSON(w, 401, outcome)
		return
	}
	ident.Stack = r.Header.Get(stackHeader)
	principals := h.auth.PrincipalIDs(ctx, ident)
	if len(principals) > 0 {
		principal = strings.Join(principals, ",")
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		errorJSON(w, 400, outcome)
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		errorJSON(w, 400, outcome)
		return
	}
	if err := domain.ValidateRequest(req); err != nil {
		errorJSON(w, 400, outcome)
		return
	}
	auditedScope = req.Scope
	auditedPermissions = req.Permissions
	if !h.auth.covers(githubGrants{}, principals, req) {
		outcome = "permission_denied"
		errorJSON(w, 403, outcome)
		return
	}
	select {
	case h.capacity <- struct{}{}:
		defer func() { <-h.capacity }()
	default:
		outcome = "rate_limited"
		errorJSON(w, 429, outcome)
		return
	}
	issued, err := h.issuer.Issue(ctx, req)
	if err != nil {
		status, code := classifyGitHub(err)
		outcome = code
		errorJSON(w, status, code)
		return
	}
	if issued.Value == "" || issued.ExpiresAt.IsZero() {
		outcome = "github_upstream_error"
		errorJSON(w, 502, outcome)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(issued); err != nil {
		outcome = "delivery_failed"
		return
	}
	outcome = "allowed"
}
func classifyGitHub(err error) (int, string) {
	var rate *github.RateLimitError
	if errors.As(err, &rate) {
		return http.StatusTooManyRequests, "rate_limited"
	}
	var abuse *github.AbuseRateLimitError
	if errors.As(err, &abuse) {
		return http.StatusTooManyRequests, "rate_limited"
	}
	var api *github.ErrorResponse
	if errors.As(err, &api) && api.Response != nil {
		switch api.Response.StatusCode {
		case 404:
			return 404, "repository_not_found"
		case 429:
			return 429, "rate_limited"
		case 500, 502, 503, 504:
			return 503, "github_unavailable"
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return 503, "github_unavailable"
	}
	return 502, "github_upstream_error"
}
