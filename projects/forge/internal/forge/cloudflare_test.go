package forge

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sphr2k/forge/internal/forge/cloudflare"
)

const lifetimePolicyGrant = `r2:
        buckets: [example-state]
        prefix: production/network/
        actions: [HeadObject, GetObject, PutObject, DeleteObject]
        maxTTL: 2h`

func lifetimePolicy(t *testing.T, grant string) string {
	t.Helper()
	return strings.Replace(actionsExample(t), "r2: {buckets: [example-state], prefix: production/, actions: [GetObject]}", grant, 1)
}

func TestCloudflareR2LifetimePolicy(t *testing.T) {
	for name, invalid := range map[string]string{
		"above r2MaxTTL": strings.Replace(lifetimePolicyGrant, "2h", "24h1s", 1),
		"negative":       strings.Replace(lifetimePolicyGrant, "2h", "-1s", 1),
		"fraction":       strings.Replace(lifetimePolicyGrant, "2h", "45m500ms", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ParsePolicy([]byte(lifetimePolicy(t, invalid))); err == nil {
				t.Fatal("invalid lifetime was accepted")
			}
		})
	}
}

func TestCloudflareR2LifetimeExchange(t *testing.T) {
	a, issuers, err := ParsePolicy([]byte(lifetimePolicy(t, lifetimePolicyGrant)))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	a.issuers = testIssuers(key, issuers...)
	// Use a higher test request budget to exercise the scope checks independently.
	a.cloudflare.PerMinute = 100
	var logs bytes.Buffer
	handler := NewSTSHandler(a, nil, 1, slog.New(slog.NewJSONHandler(&logs, nil)))
	r2, err := cloudflare.NewR2(a.cloudflare.Account, "test-key", "parent-secret")
	if err != nil {
		t.Fatal(err)
	}
	handler.cf = &cloudflareBroker{r2: r2, capacity: make(chan struct{}, 1)}
	claims := actionsClaims()
	claims[audClaim] = "forge-cloudflare-r2"
	raw := signClaims(t, key, claims)

	const prefix = "production/network/"
	const bucket = "example-state"
	const actions = `["GetObject","PutObject","DeleteObject"]`
	tests := []struct {
		name, account, bucket, prefix, actions, ttl string
		code                                        int
		seconds                                     int64
	}{
		{"default", a.cloudflare.Account, bucket, prefix, actions, "", 200, 300},
		{"explicit short", a.cloudflare.Account, bucket, prefix, actions, "300", 200, 300},
		{"narrow short prefix", a.cloudflare.Account, bucket, prefix + "sub/", actions, "300", 200, 300},
		{"whole lifetime", a.cloudflare.Account, bucket, prefix, actions, "7200", 200, 7200},
		{"whole lifetime, narrow prefix", a.cloudflare.Account, bucket, prefix + "sub/", actions, "7200", 200, 7200},
		{"above grant", a.cloudflare.Account, bucket, prefix, actions, "7201", 403, 0},
		{"above r2MaxTTL", a.cloudflare.Account, bucket, prefix, actions, "86401", 400, 0},
		{"other account", strings.Repeat("b", 32), bucket, prefix, actions, "7200", 400, 0},
		{"other bucket", a.cloudflare.Account, "other-state", prefix, actions, "7200", 403, 0},
		{"sibling", a.cloudflare.Account, bucket, "production/network-other/", actions, "7200", 403, 0},
		{"broader", a.cloudflare.Account, bucket, "production/", actions, "7200", 403, 0},
		{"whole bucket beyond grant", a.cloudflare.Account, bucket, "", actions, "7200", 403, 0},
		{"encoded", a.cloudflare.Account, bucket, prefix + "%2F/", actions, "7200", 400, 0},
		{"navigation", a.cloudflare.Account, bucket, prefix + "../", actions, "7200", 400, 0},
		{"no boundary", a.cloudflare.Account, bucket, strings.TrimSuffix(prefix, "/"), actions, "7200", 400, 0},
		{"listing", a.cloudflare.Account, bucket, prefix, `["ListObjectsV2"]`, "7200", 403, 0},
		{"admin", a.cloudflare.Account, bucket, prefix, `["DeleteBucket"]`, "7200", 400, 0},
		{"zero", a.cloudflare.Account, bucket, prefix, actions, "0", 400, 0},
	}
	send := func(t *testing.T, body string, want int, seconds int64) {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, r2Path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+raw)
		req.Header.Set("Content-Type", "application/json")
		before := time.Now().UTC().Truncate(time.Second)
		handler.ServeHTTP(w, req)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("status = %d, want %d", w.Code, want)
		}
		if w.Code != http.StatusOK {
			if strings.Contains(w.Body.String(), "session_token") {
				t.Fatal("rejected exchange returned credentials")
			}
			return
		}
		var response struct {
			SessionToken string    `json:"session_token"`
			TemporaryKey string    `json:"secret_access_key"`
			ExpiresAt    time.Time `json:"expires_at"`
		}
		if json.Unmarshal(w.Body.Bytes(), &response) != nil || response.SessionToken == "" || response.TemporaryKey == "" ||
			response.ExpiresAt.Before(before.Add(time.Duration(seconds)*time.Second)) ||
			response.ExpiresAt.After(time.Now().Truncate(time.Second).Add(time.Duration(seconds)*time.Second)) {
			t.Fatal("missing result or unexpected expiration")
		}
		if strings.Contains(logs.String(), response.SessionToken) || strings.Contains(logs.String(), response.TemporaryKey) {
			t.Fatal("audit disclosed credentials")
		}
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"account":%q,"r2":{"bucket":%q,"prefix":%q,"actions":%s}`, tc.account, tc.bucket, tc.prefix, tc.actions)
			if tc.ttl != "" {
				body += `,"ttl_seconds":` + tc.ttl
			}
			send(t, body+"}", tc.code, tc.seconds)
		})
	}
	const longBody = `{"account":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","r2":{"bucket":"example-state","prefix":"production/network/","actions":["GetObject"]},"ttl_seconds":7200}`
	// A second grant cannot lend its actions beyond its own lifetime.
	var held *cloudflare.R2Policy
	for _, g := range a.grants {
		if g.Cloudflare != nil && g.Cloudflare.R2 != nil {
			held = g.Cloudflare.R2
			short := *held
			short.Actions, short.MaxTTL = []string{"PutObject"}, 5*time.Minute
			held.Actions = []string{"GetObject"}
			a.grants = append(a.grants, GrantConfig{Principal: g.Principal, Cloudflare: &CloudflareGrant{R2: &short}})
			break
		}
	}
	combined := strings.Replace(longBody, `"GetObject"`, `"GetObject","PutObject"`, 1)
	send(t, longBody, http.StatusOK, 7200)
	send(t, combined, http.StatusForbidden, 0)
	send(t, strings.Replace(combined, "7200", "300", 1), http.StatusOK, 300)
	// Without its own lifetime, a grant lasts up to r2MaxTTL.
	held.MaxTTL = 0
	send(t, strings.Replace(longBody, "7200", "86400", 1), http.StatusOK, 86400)
	if strings.Contains(logs.String(), raw) || strings.Contains(logs.String(), "parent-secret") ||
		!strings.Contains(logs.String(), "other-state") || !strings.Contains(logs.String(), `"ttl_seconds":7200`) {
		t.Fatal("audit scope, lifetime or redaction mismatch")
	}
}

// An R2 wildcard names every bucket of the account for one exact directory and actions. Only an
// issuer with people: true may hold it, and it may not share a grant with named buckets.
func TestCloudflareR2Wildcard(t *testing.T) {
	a := &Auth{cloudflare: &CloudflareConfig{Account: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}
	var r2 r2Grants
	people := IssuerConfig{ID: "people", Issuer: "https://people.test", Audiences: []string{"r2-only"}, Usages: []string{"cloudflare-r2"}, People: true}
	actions := IssuerConfig{ID: "actions", Issuer: actionsIssuer, Audiences: []string{"forge-cloudflare-r2"}, Usages: []string{actionsUsage}}
	grant := func(buckets ...string) GrantConfig {
		return GrantConfig{Principal: "owner", Cloudflare: &CloudflareGrant{R2: &cloudflare.R2Policy{Buckets: buckets, Prefix: "data/", Actions: []string{"GetObject"}}}}
	}
	if err := r2.validate(grant("*"), people, a); err != nil {
		t.Fatal(err)
	}
	if err := r2.validate(grant("*"), actions, a); err == nil {
		t.Fatal("GitHub Actions issuer accepted an R2 wildcard")
	}
	if err := r2.validate(grant("*", "a-bucket"), people, a); err == nil {
		t.Fatal("wildcard shared a grant with a named bucket")
	}
	workload := people
	workload.People = false
	if err := r2.validate(grant("*"), workload, a); err == nil {
		t.Fatal("issuer without people: true accepted an R2 wildcard")
	}
	whole := GrantConfig{Principal: "owner", Cloudflare: &CloudflareGrant{R2: &cloudflare.R2Policy{Buckets: []string{"*"}, Actions: []string{"GetObject", "DeleteObject"}}}}
	if err := r2.validate(whole, people, a); err != nil {
		t.Fatal(err)
	}
	if err := r2.validate(whole, actions, a); err == nil {
		t.Fatal("GitHub Actions issuer accepted a bucket-wide grant")
	}
	named := GrantConfig{Principal: "owner", Cloudflare: &CloudflareGrant{R2: &cloudflare.R2Policy{Buckets: []string{"a-bucket"}, Actions: []string{"GetObject"}}}}
	if err := r2.validate(named, actions, a); err == nil {
		t.Fatal("GitHub Actions issuer accepted a grant without prefix")
	}
	covering := []cloudflare.R2Grant{{Bucket: "*", Prefix: "data/", Actions: []string{"GetObject"}}}
	if !cloudflare.CoversR2(covering, cloudflare.R2Grant{Bucket: "any-bucket", Prefix: "data/x/", Actions: []string{"GetObject"}}) {
		t.Fatal("wildcard does not cover a named bucket")
	}
	if cloudflare.CoversR2(covering, cloudflare.R2Grant{Bucket: "*", Prefix: "data/", Actions: []string{"GetObject"}}) {
		t.Fatal("wildcard accepted as a requested bucket")
	}
}

// One issuer for people may hold grants of several credential types: one R2 grant per bucket,
// or the R2 wildcard as its only bucket.
func TestCloudflareR2IdentityIssuer(t *testing.T) {
	const policy = `apiVersion: forge/v1
cloudflare: {account: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, defaultTTL: 5m, maxTTL: 5m, cleanupInterval: 1m, tokenBudget: 10, concurrent: 2, perMinute: 100}
issuers:
  - {id: people, issuer: https://people.test, audiences: [r2-only], usages: [sts, cloudflare-r2], people: true}
principals:
  - {id: owner, issuer: people, condition: "claims.email == 'owner@example.test'"}
  - {id: operator, issuer: people, condition: "claims.email == 'operator@example.test'"}
grants:
  - principal: owner
    github:
      scope: {owner: example, repositories: {selection: all}}
      permissions: {repository: {contents: read}}
  - principal: owner
    cloudflare:
      r2: {buckets: [first-bucket], prefix: data/, actions: [GetObject, PutObject]}
  - principal: owner
    cloudflare:
      r2: {buckets: [second-bucket, fourth-bucket], prefix: data/, actions: [GetObject]}
  - principal: operator
    cloudflare:
      r2: {buckets: ["*"], prefix: data/, actions: [GetObject]}
`
	for name, buckets := range map[string]string{
		"mixed wildcard": `buckets: ["*", second-bucket]`, "duplicate": "buckets: [second-bucket, second-bucket]",
		"old form": "bucket: second-bucket", "empty": "buckets: []",
	} {
		if _, _, err := ParsePolicy([]byte(strings.Replace(policy, "buckets: [second-bucket, fourth-bucket]", buckets, 1))); err == nil {
			t.Fatalf("%s bucket list was accepted", name)
		}
	}
	for name, usages := range map[string]string{
		"oci in list": "usages: [sts, oci]", "duplicate": "usages: [sts, sts]", "unknown": "usages: [sts, other]",
		"old form": "usage: sts", "empty": "usages: []", "missing r2": "usages: [sts]",
	} {
		if _, _, err := ParsePolicy([]byte(strings.Replace(policy, "usages: [sts, cloudflare-r2]", usages, 1))); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
	a, issuers, err := ParsePolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	a.issuers = testIssuers(key, issuers...)
	handler := NewSTSHandler(a, nil, 1, slog.New(slog.NewJSONHandler(new(bytes.Buffer), nil)))
	r2, err := cloudflare.NewR2(a.cloudflare.Account, "test-key", "parent-secret")
	if err != nil {
		t.Fatal(err)
	}
	handler.cf = &cloudflareBroker{r2: r2, capacity: make(chan struct{}, 1)}
	if !a.HasSTS() {
		t.Fatal("identity issuer does not serve GitHub exchanges")
	}
	token := func(email, audience string) string {
		return signClaims(t, key, map[string]any{"iss": "https://people.test", "aud": audience, "sub": "person",
			"email": email, "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix()})
	}
	for usage, accepted := range map[string]bool{"sts": true, "cloudflare-r2": true, "cloudflare-api": false, "doppler": false, "oci": false} {
		_, err := a.VerifyFor(t.Context(), token("owner@example.test", "r2-only"), usage)
		if (err == nil) != accepted {
			t.Fatalf("VerifyFor(%s) error = %v, want accepted %v", usage, err, accepted)
		}
	}
	for _, tc := range []struct {
		name, email, audience, bucket, actions string
		code                                   int
	}{
		{"first bucket", "owner@example.test", "r2-only", "first-bucket", `["GetObject","PutObject"]`, 200},
		{"second bucket", "owner@example.test", "r2-only", "second-bucket", `["GetObject"]`, 200},
		{"listed bucket", "owner@example.test", "r2-only", "fourth-bucket", `["GetObject"]`, 200},
		{"action outside grant", "owner@example.test", "r2-only", "second-bucket", `["PutObject"]`, 403},
		{"ungranted bucket", "owner@example.test", "r2-only", "third-bucket", `["GetObject"]`, 403},
		{"other person", "other@example.test", "r2-only", "first-bucket", `["GetObject"]`, 403},
		{"other audience", "owner@example.test", "sts-only", "first-bucket", `["GetObject"]`, 401},
		{"wildcard, any bucket", "operator@example.test", "r2-only", "third-bucket", `["GetObject"]`, 200},
		{"wildcard, other action", "operator@example.test", "r2-only", "third-bucket", `["PutObject"]`, 403},
		{"wildcard does not widen owner", "owner@example.test", "r2-only", "third-bucket", `["GetObject"]`, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"account":%q,"r2":{"bucket":%q,"prefix":"data/","actions":%s}}`, a.cloudflare.Account, tc.bucket, tc.actions)
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, r2Path, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+token(tc.email, tc.audience))
			req.Header.Set("Content-Type", "application/json")
			handler.ServeHTTP(w, req)
			if w.Code != tc.code || (w.Code == http.StatusOK) != strings.Contains(w.Body.String(), "session_token") {
				t.Fatalf("status = %d, want %d", w.Code, tc.code)
			}
		})
	}
}

// Ordinary R2 lifetimes come from the runtime configuration, bounded only by Cloudflare's own limit.
func TestCloudflareR2LifetimeConfig(t *testing.T) {
	base := func() CloudflareConfig {
		return CloudflareConfig{Account: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", DefaultTTL: 15 * time.Minute, MaxTTL: time.Hour}
	}
	c := base()
	if err := c.validate(); err != nil || c.R2DefaultTTL != 5*time.Minute || c.R2MaxTTL != 24*time.Hour {
		t.Fatalf("defaults: %v, default %v, max %v", err, c.R2DefaultTTL, c.R2MaxTTL)
	}
	c = base()
	c.R2MaxTTL = 2 * time.Minute
	if err := c.validate(); err != nil || c.R2DefaultTTL != 2*time.Minute {
		t.Fatalf("lower ceiling must cap the default: %v, default %v", err, c.R2DefaultTTL)
	}
	c = base()
	c.R2MaxTTL = cloudflare.R2Limit
	if err := c.validate(); err != nil {
		t.Fatal("Cloudflare's limit was rejected")
	}
	for name, mutate := range map[string]func(*CloudflareConfig){
		"above Cloudflare's limit": func(c *CloudflareConfig) { c.R2MaxTTL = cloudflare.R2Limit + time.Second },
		"default above ceiling":    func(c *CloudflareConfig) { c.R2MaxTTL = 10 * time.Minute; c.R2DefaultTTL = 20 * time.Minute },
		"fractional ceiling":       func(c *CloudflareConfig) { c.R2MaxTTL = 10*time.Minute + time.Millisecond },
		"fractional default":       func(c *CloudflareConfig) { c.R2DefaultTTL = time.Minute + time.Millisecond },
		"negative default":         func(c *CloudflareConfig) { c.R2DefaultTTL = -time.Second },
	} {
		c := base()
		mutate(&c)
		if c.validate() == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
}
