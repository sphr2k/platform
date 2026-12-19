package forge

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/sphr2k/forge/internal/forge/doppler"
)

func dopplerExample(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../config/forge/doppler.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestDopplerPolicy(t *testing.T) {
	example := dopplerExample(t)
	for _, pair := range [][2]string{
		{"forge-doppler", "forge-cloudflare-api"},
		{"tokenBudget: 6", "tokenBudget: 0"},
		{"tokenBudget: 6", "tokenBudget: 50"},
		{"ttl: 3m", "ttl: 301s"},
		{"ttl: 3m", "ttl: 1.5s"},
		{"ttl: 3m", "ttl: 0s"},
		{"doppler:\n  tokenBudget: 6\n  ttl: 3m\n", ""},
		{"principal: preview", "principal: absent"},
		{"project: sample", "project: '*'"},
		{"config: dev", "config: ''"},
		{"config: dev", "config: dev, access: write"},
		{"principal: preview", "principal: preview\n    oci: {repositories: [example/target], actions: [pull]}"},
	} {
		if _, _, err := ParsePolicy([]byte(strings.Replace(example, pair[0], pair[1], 1))); err == nil {
			t.Errorf("accepted %q", pair)
		}
	}
}

type fakeDoppler struct {
	calls      int
	err        error
	credential doppler.Credential
}

func (f *fakeDoppler) Issue(_ context.Context, project, config string, ttl time.Duration) (doppler.Credential, error) {
	f.calls++
	if project != "sample" || config != "dev" || ttl != 3*time.Minute {
		return doppler.Credential{}, errors.New("unexpected request")
	}
	return f.credential, f.err
}

func TestDopplerExchange(t *testing.T) {
	a, issuers, err := ParsePolicy([]byte(dopplerExample(t)))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}
	c := issuers[0].forAudience("forge-doppler")
	a.issuers = []verifiedIssuer{{config: c, verifier: oidc.NewVerifier(c.Issuer, keys, &oidc.Config{ClientID: c.Audiences[0]})}}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	h := NewSTSHandler(a, nil, 1, logger)
	handler := NewHTTPHandler(a, &Upstream{}, h, "https://example.org", logger)
	const body = `{"project":"sample","config":"dev"}`
	claims := actionsClaims()
	claims[audClaim] = "forge-doppler"
	send := func(data string, want int) string {
		t.Helper()
		raw := signClaims(t, key, claims)
		r := httptest.NewRequest(http.MethodPost, dopplerPath, strings.NewReader(data))
		r.Header.Set("Authorization", "Bearer "+raw)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || (want == 429 && w.Header().Get("Retry-After") == "") {
			t.Fatalf("expected %d, got %d", want, w.Code)
		}
		if strings.Contains(logs.String(), raw) || strings.Contains(logs.String(), "private-canary") || strings.Contains(logs.String(), "denied-project") || (want != 200 && strings.Contains(w.Body.String(), "private-canary")) {
			t.Fatal("sensitive data in audit or error")
		}
		return w.Body.String()
	}
	send(body, 404)
	t.Setenv("DOPPLER_ISSUER_TOKEN", "")
	t.Setenv("DOPPLER_STATE_FILE", filepath.Join(t.TempDir(), "state"))
	if h.ConfigureDoppler() == nil {
		t.Fatal("missing root accepted")
	}
	t.Setenv("DOPPLER_ISSUER_TOKEN", "private-canary-root")
	if err := h.ConfigureDoppler(); err != nil {
		t.Fatal(err)
	}
	f := &fakeDoppler{credential: doppler.Credential{Token: "private-canary-token", ExpiresAt: time.Now().Add(time.Minute)}}
	h.doppler = f
	for _, aud := range []any{"forge-github", "forge-cloudflare-api", []string{"forge-doppler", "forge-github"}} {
		claims[audClaim] = aud
		send(body, 401)
	}
	claims[audClaim] = "forge-doppler"
	claims["ref_protected"] = false
	send(body, 403)
	claims["ref_protected"] = true
	claims[expiryClaim] = time.Now().Add(-time.Minute).Unix()
	send(body, 401)
	claims[expiryClaim] = time.Now().Add(time.Minute).Unix()
	send(strings.Replace(body, "sample", "denied-project", 1), 403)
	send(strings.Replace(body, "dev", "prd", 1), 403)
	send(body+"{}", 400)
	send(`{"project":"sample","config":"dev","access":"write"}`, 400)
	send(`{"project":"sample","config":"dev","ttl_seconds":301}`, 400)
	h.capacity <- struct{}{}
	send(body, 429)
	<-h.capacity
	if f.calls != 0 {
		t.Fatal("denied request reached provider")
	}
	for range 2 {
		if result := send(body, 200); !strings.Contains(result, "private-canary-token") || !strings.Contains(result, "expires_at") {
			t.Fatal("missing credential")
		}
	}
	if f.calls != 2 {
		t.Fatal("token reused")
	}
	for _, expiry := range []time.Time{{}, time.Now().Add(-time.Second), time.Now().Add(time.Hour)} {
		f.credential.ExpiresAt = expiry
		send(body, 502)
	}
	for code, failures := range map[int][]error{429: {doppler.ErrCapacity, doppler.ErrRateLimited, doppler.ErrQuota}, 503: {doppler.ErrState}, 502: {errors.New("private-canary-error")}} {
		for _, failure := range failures {
			f.err = failure
			send(body, code)
		}
	}
	for _, want := range []string{"forge.doppler.exchange", "preview", "allowed", "permission_denied", "invalid_identity", "rate_limited", "doppler_upstream_error"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("missing audit %s", want)
		}
	}
}
