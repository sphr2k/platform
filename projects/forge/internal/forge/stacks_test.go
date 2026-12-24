package forge

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
)

func stacksExample(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../config/forge/stacks.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestStackPolicy(t *testing.T) {
	example := stacksExample(t)
	for _, pair := range [][2]string{
		{"  web-app:\n", "  Web_App:\n"},
		{"    dispatch: true", "    dispatched: true"},
		{"read: [DNS Read]", "read: [DNS Write]"},
		{"read: [DNS Read]", "read: []"},
		{"write: [DNS Write]", "write: [Zone Write]"},
		{"stateBucket: example-state", "stateBucket: ''"},
		{"prefix: index/", "prefix: index"},
		{"dopplerProject: infra", "dopplerProject: ''"},
		{"workflow: stacks.yml", "workflow: ''"},
		{"@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "@main"},
		{"usages: [github-actions]", "usages: [sts]"},
	} {
		if _, _, err := ParsePolicy([]byte(strings.Replace(example, pair[0], pair[1], 1))); err == nil {
			t.Errorf("accepted %q", pair)
		}
	}
	if _, _, err := ParsePolicy([]byte(example[:strings.Index(example, "stackDefaults:")] + example[strings.Index(example, "stacks:\n"):])); err == nil {
		t.Error("accepted stacks without defaults")
	}
}

func TestStackGrantsList(t *testing.T) {
	a, issuers, err := ParsePolicy([]byte(stacksExample(t)))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	c := issuers[0].forAudience("forge-grants")
	keys := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}
	a.issuers = []verifiedIssuer{{config: c, verifier: oidc.NewVerifier(c.Issuer, keys, &oidc.Config{ClientID: c.Audiences[0]})}}
	logger := slog.New(slog.DiscardHandler)
	handler := NewHTTPHandler(a, &Upstream{}, NewSTSHandler(a, nil, 1, logger), "https://example.org", logger)
	send := func(method, stack, event string, overrides map[string]any, status int) string {
		t.Helper()
		ref := "refs/heads/main"
		claims := actionsClaims()
		if event == pullRequestEvent {
			ref = "refs/pull/12/merge"
			claims["base_ref"] = "main"
		}
		maps.Copy(claims, map[string]any{
			audClaim: "forge-grants", "event_name": event, "ref": ref, "ref_protected": "false", "repository_visibility": "private",
			"workflow_ref":     "example/infra/.github/workflows/stacks.yml@" + ref,
			"job_workflow_ref": testReusableRef, "job_workflow_sha": testReusableSHA,
		})
		maps.Copy(claims, overrides)
		r := httptest.NewRequest(method, grantsPath, nil)
		r.Header.Set("Authorization", "Bearer "+signClaims(t, key, claims))
		if stack != "" {
			r.Header.Set(stackHeader, stack)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: expected %d, got %d %s", stack, event, status, w.Code, w.Body)
		}
		return strings.TrimSpace(w.Body.String())
	}
	const account = `"account":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`
	const secrets = `{"type":"doppler","request":{"project":"infra","config":"prd_web_app"}}`
	plan := `{"grants":[{"type":"cloudflare-r2","request":{` + account + `,"ttl_seconds":1800,"r2":{"bucket":"example-state","prefix":"web-app/","actions":["HeadObject","GetObject"]}}},` +
		secrets + `,{"type":"cloudflare-api","request":{` + account + `,"ttl_seconds":1800,"api":[{"permissions":["Workers Scripts Read"]},{"zone":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","permissions":["DNS Read"]}]}}]}`
	apply := `{"grants":[{"type":"cloudflare-r2","request":{` + account + `,"ttl_seconds":1800,"r2":{"bucket":"example-state","prefix":"web-app/","actions":["HeadObject","GetObject","PutObject","DeleteObject"]}}},` +
		`{"type":"cloudflare-r2","request":{` + account + `,"r2":{"bucket":"example-state","prefix":"_backup/web-app/","actions":["PutObject"]}}},` +
		`{"type":"cloudflare-r2","request":{` + account + `,"r2":{"bucket":"example-data","prefix":"index/","actions":["GetObject","PutObject"]}}},` +
		secrets + `,{"type":"cloudflare-api","request":{` + account + `,"ttl_seconds":1800,"api":[{"permissions":["Workers Scripts Read","Workers Scripts Write"]},{"zone":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","permissions":["DNS Read","DNS Write"]}]}}]}`
	for event, want := range map[string]string{pullRequestEvent: plan, pushAction: apply, manualEvent: apply} {
		if got := send(http.MethodGet, "web-app", event, nil, http.StatusOK); got != want {
			t.Errorf("%s:\n got %s\nwant %s", event, got, want)
		}
	}
	host := send(http.MethodGet, "vm-host", pullRequestEvent, nil, http.StatusOK)
	if !strings.Contains(host, `{"type":"doppler","request":{"project":"hosts","config":"prd"}},{"type":"oracle"}]`) || strings.Contains(host, "web-app") {
		t.Errorf("unexpected grants %s", host)
	}
	send(http.MethodGet, "vm-host", manualEvent, nil, http.StatusForbidden)
	send(http.MethodGet, "other", pushAction, nil, http.StatusForbidden)
	send(http.MethodGet, "", pushAction, nil, http.StatusForbidden)
	// Naming a stack is no proof: only the pinned workflow called by the stacks' own caller may do it.
	for claim, value := range map[string]string{
		"workflow_ref":     "example/infra/.github/workflows/web-app.yml@refs/heads/main",
		"job_workflow_ref": "example/infra/.github/workflows/stacks.yml@refs/heads/main",
	} {
		send(http.MethodGet, "web-app", pushAction, map[string]any{claim: value}, http.StatusForbidden)
	}
	send(http.MethodGet, "web-app", pushAction, map[string]any{audClaim: "forge-doppler"}, http.StatusUnauthorized)
	send(http.MethodPost, "web-app", pushAction, nil, http.StatusNotFound)

	// Every listed request must pass the decoder and the check of its own exchange.
	for _, g := range a.heldGrants([]string{"web-app-apply"}) {
		if q, ok := g.Request.(exchangeRequest); ok {
			body, _ := json.Marshal(q)
			r := httptest.NewRequest(http.MethodPost, r2Path, bytes.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			var decoded exchangeRequest
			ttl, valid := decoded.decode(httptest.NewRecorder(), r, a.cloudflare, g.Type)
			if !valid || !a.coversCloudflare([]string{"web-app-apply"}, decoded, ttl) {
				t.Errorf("listed request is refused: %s", body)
			}
		}
	}
}
