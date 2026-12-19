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
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/sphr2k/forge/internal/forge/cloudflare"
)

const expiryClaim = "exp"
const audClaim = "aud"

func actionsExample(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../config/forge/actions.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestActionsPolicy(t *testing.T) {
	example := actionsExample(t)
	for _, pair := range [][2]string{
		{"usages: [github-actions]", "usages: [sts]"}, {ociAudience, "forge-test"},
		{"forge-cloudflare-api, ", ""}, {"ownerId: \"123\"", ""}, {"event: push", "event: pull_request_target"},
		{"workflow: deploy.yml", "workflow: '*' "}, {"Account Settings Read", "Account API Tokens Write"},
		{"production/", "*/"}, {"maxTTL: 1h", "maxTTL: 1m"}, {"perMinute: 20", "perMinute: -1"},
		{"issuer: actions", "issuer: unknown"}, {"issuer: actions", "issuer: actions\n    other: true"},
		{"usages: [github-actions]", "usages: [github-actions]\n    jwksUri: https://example.org"},
	} {
		if _, _, err := ParsePolicy([]byte(strings.Replace(example, pair[0], pair[1], 1))); err == nil {
			t.Errorf("accepted %q", pair)
		}
	}
}

func actionsClaims() map[string]any {
	return map[string]any{
		issuerClaim: actionsIssuer, audClaim: "forge-cloudflare-api", issuedClaim: time.Now().Unix(), expiryClaim: time.Now().Add(5 * time.Minute).Unix(),
		"ref": "refs/heads/main", "ref_protected": "true", "repository": "example/infra", "repository_owner_id": "123", "repository_id": "456",
		"event_name": "push", "workflow_ref": "example/infra/.github/workflows/deploy.yml@refs/heads/main",
		"environment": "production", "runner_environment": "github-hosted",
	}
}

func TestActionsStructuralChecks(t *testing.T) {
	a, _, err := ParsePolicy([]byte(strings.Replace(actionsExample(t), `claims.runner_environment == "github-hosted"`, "true", 1)))
	if err != nil {
		t.Fatal(err)
	}
	allowed := func(c map[string]any) bool {
		return a.Allowed(t.Context(), &VerifiedIdentity{IssuerID: "actions", Claims: c}, "example/target", "pull")
	}
	if !allowed(actionsClaims()) {
		t.Fatal("valid principal denied")
	}
	for k, v := range map[string]any{"repository": "fork/infra", "repository_id": "987", "repository_owner_id": "111", "ref": "refs/heads/other", "event_name": "pull_request_target", "ref_protected": false, "workflow_ref": "wrong.yml", "job_workflow_ref": "untrusted", "environment": "preview"} {
		c := actionsClaims()
		c[k] = v
		if allowed(c) {
			t.Errorf("accepted incorrect %s", k)
		}
		delete(c, k)
		if k != "job_workflow_ref" && allowed(c) {
			t.Errorf("accepted missing %s", k)
		}
	}
	sha := strings.Repeat("a", 40)
	b := a.principals[0].cfg.Actions
	b.Reusable = "example/ci/.github/workflows/shared.yml@" + sha
	c := actionsClaims()
	if allowed(c) {
		t.Fatal("missing reusable accepted")
	}
	c["job_workflow_ref"] = b.Reusable
	c["job_workflow_sha"] = sha
	if !allowed(c) {
		t.Fatal("pinned reusable denied")
	}
	c["job_workflow_sha"] = "wrong-sha"
	if allowed(c) {
		t.Fatal("unpinned reusable accepted")
	}
}

type apiFixture struct {
	calls int
	ttl   time.Duration
	err   error
}

func (f *apiFixture) Issue(_ context.Context, _ []cloudflare.APIGrant, ttl time.Duration) (any, error) {
	f.calls++
	f.ttl = ttl
	return map[string]string{"token": "test-secret"}, f.err
}

func TestActionsExchange(t *testing.T) {
	a, issuers, err := ParsePolicy([]byte(actionsExample(t)))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}
	for _, aud := range issuers[0].Audiences {
		c := issuers[0].forAudience(aud)
		a.issuers = append(a.issuers, verifiedIssuer{config: c, verifier: oidc.NewVerifier(c.Issuer, keys, &oidc.Config{ClientID: aud})})
	}
	var logs bytes.Buffer
	h := NewSTSHandler(a, &fakeIssuer{}, 2, slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Setenv("CLOUDFLARE_API_TOKEN", "")
	if h.ConfigureCloudflare(t.Context()) == nil {
		t.Fatal("accepted missing root")
	}
	api := &apiFixture{}
	r2, err := cloudflare.NewR2(a.cloudflare.Account, "key", "parent-secret")
	if err != nil {
		t.Fatal(err)
	}
	h.cf = &cloudflareBroker{api: api, r2: r2, capacity: make(chan struct{}, 1)}
	send := func(path string, c map[string]any, body string, want int) string {
		t.Helper()
		raw := signClaims(t, key, c)
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+raw)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || (want == 429 && w.Header().Get("Retry-After") == "") {
			t.Fatalf("expected %d, got %d", want, w.Code)
		}
		if strings.Contains(logs.String(), raw) || strings.Contains(w.Body.String(), "parent-secret") {
			t.Fatal("secret exposure")
		}
		return w.Body.String()
	}
	const prefix = `{"account":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",`
	const body = prefix + `"api":[{"permissions":["Account Settings Read"]}]}`
	const obj = prefix + `"r2":{"bucket":"example-state","prefix":"production/network/","actions":["GetObject"]}}`
	c := actionsClaims()
	for k, v := range map[string]any{audClaim: ociAudience, issuerClaim: "other", expiryClaim: 1} {
		bad := actionsClaims()
		bad[k] = v
		send(apiPath, bad, body, 401)
	}
	multi := actionsClaims()
	multi[audClaim] = []string{"forge-cloudflare-api", ociAudience}
	send(apiPath, multi, body, 401)
	c["event_name"] = "pull_request"
	send(apiPath, c, body, 403)
	c = actionsClaims()
	c["runner_environment"] = "self-hosted"
	send(apiPath, c, body, 403)
	c = actionsClaims()
	send(r2Path, c, obj, 401)
	send(apiPath, c, obj, 400)
	send(apiPath, c, body+"{}", 400)
	send(apiPath, c, strings.Replace(body, "Settings Read", "API Tokens Write", 1), 400)
	send(apiPath, c, strings.Replace(body, "Account Settings Read", "Workers Scripts Write", 1), 403)
	send(apiPath, c, strings.Replace(body, prefix, prefix+`"ttl_seconds":3601,`, 1), 400)
	send(apiPath, c, strings.Replace(body, "aaaa", "bbbb", 1), 400)
	h.cf.capacity <- struct{}{}
	send(apiPath, c, body, 429)
	<-h.cf.capacity
	if api.calls != 0 {
		t.Fatal("issued before authorization")
	}
	if !strings.Contains(send(apiPath, c, body, 200), "test-secret") || api.ttl != 15*time.Minute {
		t.Fatal("wrong API response")
	}
	send(apiPath, c, strings.Replace(body, prefix, prefix+`"ttl_seconds":60,`, 1), 200)
	if api.ttl != time.Minute || api.calls != 2 {
		t.Fatal("TTL or cache")
	}
	api.err = errors.New("parent-secret")
	send(apiPath, c, body, 502)
	api.err = cloudflare.ErrLimited
	send(apiPath, c, body, 429)
	c[audClaim] = "forge-cloudflare-r2"
	send(r2Path, c, strings.Replace(obj, "production/", "private/", 1), 403)
	if !strings.Contains(send(r2Path, c, obj, 200), "session_token") {
		t.Fatal("missing R2 token")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, r2Path, strings.NewReader(obj))
	req.Header.Set("Authorization", "Bearer "+signClaims(t, key, c))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code == 200 || strings.Contains(w.Body.String(), "session_token") {
		t.Fatal("issued after request cancellation")
	}
	a.cloudflare.PerMinute = 1
	send(r2Path, c, obj, 429)
	c[audClaim] = "forge-github"
	send("/v1/sts/github/token", c, `{"scope":{"owner":"example","repositories":{"selection":"selected","names":["target"]}},"permissions":{"repository":{"contents":"read"}}}`, 200)
	if strings.Contains(logs.String(), "secret") || strings.Contains(logs.String(), "session_token") {
		t.Fatal("credential in log")
	}
}

func TestPrivateManualPin(t *testing.T) {
	sha := strings.Repeat("a", 40)
	policy := strings.Replace(actionsExample(t), "event: push", "event: workflow_dispatch\n      commit: "+sha, 1)
	a, _, err := ParsePolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	b := a.principals[0].cfg.Actions
	c := actionsClaims()
	c["event_name"] = "workflow_dispatch"
	c["sha"], c["workflow_sha"], c["repository_visibility"] = sha, sha, "private"
	c["ref_protected"] = "false"
	if !b.matches(c) {
		t.Fatal("reviewed private commit denied")
	}
	for _, claim := range []string{"sha", "workflow_sha", "repository_visibility", "ref", "workflow_ref", "event_name"} {
		saved := c[claim]
		c[claim] = "different"
		if b.matches(c) {
			t.Errorf("accepted changed %s", claim)
		}
		c[claim] = saved
	}
	for _, invalid := range []string{strings.Replace(policy, sha, "main", 1), strings.Replace(policy, "workflow_dispatch", "push", 1)} {
		if _, _, err := ParsePolicy([]byte(invalid)); err == nil {
			t.Fatal("unsafe pin accepted")
		}
	}
}
