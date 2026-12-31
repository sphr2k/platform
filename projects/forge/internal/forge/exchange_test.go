package forge

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sphr2k/forge/internal/forge/doppler"
)

const exchangePolicy = `apiVersion: forge/v1
cloudflare: {account: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, apiBoundary: {account: [Account Settings Read]}}
doppler: {tokenBudget: 6, ttl: 3m}
oracle: {domain: "https://idcs-0.identity.oraclecloud.com", clientId: example-client, resourceType: github}
issuers:
  - id: actions
    issuer: https://token.actions.githubusercontent.com
    usages: [github-actions]
    audiences: [forge-github, forge-cloudflare-api, forge-doppler, forge-oracle, forge-grants]
principals:
  - id: deploy
    issuer: actions
    actions: {ownerId: "123", repositoryId: "456", repository: example/infra, event: push, ref: refs/heads/main, workflow: deploy.yml}
    condition: 'true'
grants:
  - principal: deploy
    github:
      scope: {owner: example, repositories: {selection: selected, names: [target]}}
      permissions: {repository: {contents: read}}
  - principal: deploy
    cloudflare: {api: {permissions: [Account Settings Read]}}
  - principal: deploy
    doppler: {project: sample, config: dev}
  - principal: deploy
    oracle: true
`

// observedBody records whether the exchange read the body, and may wait before it arrives.
type observedBody struct {
	io.Reader
	wait time.Duration
	read bool
}

func (b *observedBody) Read(p []byte) (int, error) {
	if !b.read {
		time.Sleep(b.wait)
	}
	b.read = true
	return b.Reader.Read(p)
}

// TestExchangeSequence runs the same cases against every exchange.
func TestExchangeSequence(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jobClaims := func(audience string) map[string]any {
		claims := actionsClaims()
		maps.Copy(claims, map[string]any{audClaim: audience, "run_id": "1", "run_attempt": "1", "check_run_id": "2"})
		return claims
	}
	oracleBody, err := json.Marshal(oracleRequest{SubjectToken: signClaims(t, key, jobClaims("oracle")), PublicKey: publicKey(t, &key.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	type provider struct {
		capacity chan struct{}
		calls    func() int
		fail     func()
	}
	for _, x := range []struct {
		name, path, body string
		grants           grantType
		configure        func(h *STSHandler) provider
	}{
		{"github", githubPath, testGitHubBody, githubGrants{}, func(h *STSHandler) provider {
			f := &fakeIssuer{}
			h.issuer = f
			return provider{h.capacity, func() int { return int(f.calls.Load()) }, func() { f.err = errors.New("upstream") }}
		}},
		{"cloudflare-api", apiPath, `{"account":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","api":[{"permissions":["Account Settings Read"]}]}`, apiGrants{}, func(h *STSHandler) provider {
			f := &apiFixture{}
			h.cf = &cloudflareBroker{api: f, capacity: make(chan struct{}, 1)}
			return provider{h.cf.capacity, func() int { return f.calls }, func() { f.err = errors.New("upstream") }}
		}},
		{"doppler", dopplerPath, `{"project":"sample","config":"dev"}`, dopplerGrants{}, func(h *STSHandler) provider {
			f := &fakeDoppler{credential: doppler.Credential{Token: "private-canary-token", ExpiresAt: time.Now().Add(time.Minute)}}
			h.doppler = f
			return provider{h.capacity, func() int { return f.calls }, func() { f.err = errors.New("upstream") }}
		}},
		{"oracle", oraclePath, string(oracleBody), oracleGrants{}, func(h *STSHandler) provider {
			f := &fakeOracle{}
			h.oracle = f
			return provider{h.capacity, func() int { return f.calls }, func() { f.err = errors.New("upstream") }}
		}},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			a, issuers, err := ParsePolicy([]byte(exchangePolicy))
			if err != nil {
				t.Fatal(err)
			}
			a.issuers = testIssuers(key, issuers...)
			var logs bytes.Buffer
			h := NewSTSHandler(a, nil, 1, slog.New(slog.NewJSONHandler(&logs, nil)))
			p := x.configure(h)
			valid := jobClaims("forge-" + x.name)
			with := func(name string, value any) map[string]any {
				claims := maps.Clone(valid)
				claims[name] = value
				return claims
			}
			// send checks the answer and the audit event. Without claims, there is no identity.
			send := func(t *testing.T, claims map[string]any, body io.Reader, status int, outcome string) {
				t.Helper()
				logs.Reset()
				r := httptest.NewRequest(http.MethodPost, x.path, body)
				r.Header.Set("Content-Type", "application/json")
				raw := "no identity"
				if claims != nil {
					raw = signClaims(t, key, claims)
					r.Header.Set("Authorization", "Bearer "+raw)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != status || status != http.StatusOK && !strings.Contains(w.Body.String(), `"`+outcome+`"`) {
					t.Errorf("answer %d %s, want %d %s", w.Code, w.Body, status, outcome)
				}
				if (w.Header().Get("Retry-After") != "") != (status == http.StatusTooManyRequests) {
					t.Errorf("Retry-After %q with status %d", w.Header().Get("Retry-After"), w.Code)
				}
				checkAudit(t, logs.Bytes(), outcome)
				for _, secret := range []string{raw, "test-secret", "test-token-1", "private-canary", "subject_token"} {
					if strings.Contains(logs.String(), secret) {
						t.Errorf("the audit event contains %q", secret)
					}
				}
			}
			for _, tc := range []struct {
				name   string
				claims map[string]any
			}{
				{"missing identity", nil},
				{"invalid identity", with(audClaim, "other")},
				{"expired identity", with(expiryClaim, time.Now().Add(-time.Minute).Unix())},
			} {
				t.Run(tc.name, func(t *testing.T) {
					body := &observedBody{Reader: strings.NewReader(x.body)}
					send(t, tc.claims, body, http.StatusUnauthorized, "invalid_identity")
					if body.read {
						t.Error("the body was read before the identity was verified")
					}
				})
			}
			t.Run("identity expires while the body arrives", func(t *testing.T) {
				body := &observedBody{Reader: strings.NewReader(x.body), wait: 2 * time.Second}
				send(t, with(expiryClaim, time.Now().Add(2*time.Second).Unix()), body, http.StatusUnauthorized, "invalid_identity")
				if !body.read {
					t.Error("the identity had expired before the body")
				}
			})
			t.Run("oversized body", func(t *testing.T) {
				send(t, valid, strings.NewReader(strings.Repeat(" ", maxRequestBody)+x.body), http.StatusBadRequest, "invalid_request")
			})
			t.Run("stalled body", func(t *testing.T) {
				h.timeout = 200 * time.Millisecond
				defer func() { h.timeout = exchangeTimeout }()
				logs.Reset()
				server := httptest.NewServer(h)
				body, stalled := io.Pipe()
				defer func() { _ = stalled.Close() }()
				r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+x.path, body)
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Authorization", "Bearer "+signClaims(t, key, valid))
				response, err := server.Client().Do(r)
				if err != nil {
					t.Fatal(err)
				}
				_ = response.Body.Close()
				server.Close()
				if response.StatusCode != http.StatusBadRequest {
					t.Errorf("answer %d", response.StatusCode)
				}
				checkAudit(t, logs.Bytes(), "invalid_request")
			})
			t.Run("missing grant", func(t *testing.T) {
				granted := a.grants
				defer func() { a.grants = granted }()
				a.grants = slices.DeleteFunc(slices.Clone(granted), x.grants.in)
				send(t, valid, strings.NewReader(x.body), http.StatusForbidden, "permission_denied")
			})
			t.Run("exhausted capacity", func(t *testing.T) {
				p.capacity <- struct{}{}
				defer func() { <-p.capacity }()
				send(t, valid, strings.NewReader(x.body), http.StatusTooManyRequests, "rate_limited")
			})
			if p.calls() != 0 {
				t.Fatal("a refused request reached the provider")
			}
			t.Run("allowed", func(t *testing.T) {
				send(t, valid, strings.NewReader(x.body), http.StatusOK, "allowed")
			})
			t.Run("upstream failure", func(t *testing.T) {
				p.fail()
				send(t, valid, strings.NewReader(x.body), http.StatusBadGateway, strings.TrimSuffix(x.name, "-api")+"_upstream_error")
			})
			if p.calls() != 2 {
				t.Errorf("%d provider calls, want 2", p.calls())
			}
		})
	}
}

// checkAudit expects one event with the fields that every exchange writes.
func checkAudit(t *testing.T, log []byte, outcome string) {
	t.Helper()
	var event map[string]any
	if err := json.Unmarshal(log, &event); err != nil {
		t.Fatalf("no single audit event: %v: %s", err, log)
	}
	want := []string{"domain", "duration_ms", "event", "level", "msg", "outcome", "principals", "request_id", "requested", "time", "token_id", "upstream_error"}
	if fields := slices.Sorted(maps.Keys(event)); !slices.Equal(fields, want) {
		t.Errorf("audit fields %v, want %v", fields, want)
	}
	if event["outcome"] != outcome {
		t.Errorf("audit outcome %v, want %s", event["outcome"], outcome)
	}
	// An Oracle request names no rights.
	if outcome == permissionDenied.code && event["requested"] == nil && event["domain"] != oracleUsage {
		t.Error("the audit event does not say what was denied")
	}
}
