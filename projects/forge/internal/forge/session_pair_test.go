package forge

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/sphr2k/forge/internal/forge/cloudflare"
)

// A people issuer's ID token lives minutes; the access token of the same login keeps its claims valid.
func TestSessionPair(t *testing.T) {
	const (
		iss      = "https://people.test/oidc/app"
		client   = "app-client"
		redirect = "http://127.0.0.1:8400/callback"
		policy   = `apiVersion: forge/v1
cloudflare: {account: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, defaultTTL: 5m, maxTTL: 5m, cleanupInterval: 1m, tokenBudget: 10, concurrent: 2, perMinute: 100}
issuers:
  - {id: people, issuer: https://people.test/oidc/app, audiences: [app-client], usages: [sts, cloudflare-r2]}
principals:
  - {id: admins, issuer: people, condition: "has(claims.groups) && 'homelab-admins' in claims.groups"}
grants:
  - principal: admins
    cloudflare:
      r2: {buckets: ["*"], actions: [GetObject]}
`
	)
	a, issuers, err := ParsePolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}
	a.issuers = []verifiedIssuer{{
		config:   issuers[0],
		verifier: oidc.NewVerifier(iss, keys, &oidc.Config{ClientID: client}),
		session:  oidc.NewVerifier(iss, keys, &oidc.Config{ClientID: client, SkipExpiryCheck: true}),
		access:   oidc.NewVerifier(iss, keys, &oidc.Config{SkipClientIDCheck: true}),
	}}

	login := time.Now().Add(-2 * time.Hour)
	idToken := func(k *rsa.PrivateKey, mutate func(map[string]any)) string {
		c := map[string]any{"iss": iss, "aud": client, "sub": "person", "groups": []string{"homelab-admins"},
			"iat": login.Unix(), "exp": login.Add(5 * time.Minute).Unix()}
		if mutate != nil {
			mutate(c)
		}
		return signClaims(t, k, c)
	}
	accessToken := func(k *rsa.PrivateKey, mutate func(map[string]any)) string {
		c := map[string]any{"iss": iss, "aud": redirect, "client_id": client, "sub": "person",
			"iat": login.Add(2 * time.Second).Unix(), "exp": login.Add(12 * time.Hour).Unix()}
		if mutate != nil {
			mutate(c)
		}
		return signClaims(t, k, c)
	}
	ctx := context.Background()

	ident, err := a.VerifyPair(ctx, idToken(key, nil), accessToken(key, nil), r2Usage)
	if err != nil {
		t.Fatal(err)
	}
	if ident.IssuerID != "people" || !ident.Expires.Equal(time.Unix(login.Add(12*time.Hour).Unix(), 0)) ||
		len(a.PrincipalIDs(ctx, ident)) != 1 {
		t.Fatalf("pair identity: issuer %s, expires %v, principals %v", ident.IssuerID, ident.Expires, a.PrincipalIDs(ctx, ident))
	}
	if _, err := a.VerifyPair(ctx, idToken(key, nil), "", r2Usage); err == nil {
		t.Fatal("expired ID token accepted without access token")
	}
	for name, pair := range map[string][2]string{
		"other subject":       {idToken(key, nil), accessToken(key, func(c map[string]any) { c["sub"] = "someone" })},
		"other client":        {idToken(key, nil), accessToken(key, func(c map[string]any) { c["client_id"] = "other-app" })},
		"no client":           {idToken(key, nil), accessToken(key, func(c map[string]any) { delete(c, "client_id") })},
		"other login":         {idToken(key, nil), accessToken(key, func(c map[string]any) { c["iat"] = login.Add(2 * time.Minute).Unix() })},
		"expired access":      {idToken(key, nil), accessToken(key, func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() })},
		"other issuer":        {idToken(key, nil), accessToken(key, func(c map[string]any) { c["iss"] = "https://people.test/oidc/other" })},
		"access forged":       {idToken(key, nil), accessToken(other, nil)},
		"ID token forged":     {idToken(other, nil), accessToken(key, nil)},
		"ID token audience":   {idToken(key, func(c map[string]any) { c["aud"] = "other-app" }), accessToken(key, nil)},
		"ID token as access":  {idToken(key, nil), idToken(key, func(c map[string]any) { c["exp"] = time.Now().Add(time.Hour).Unix() })},
		"not a JWT as access": {idToken(key, nil), "opaque-token"},
		"no issuance times": {idToken(key, func(c map[string]any) { delete(c, "iat") }),
			accessToken(key, func(c map[string]any) { delete(c, "iat") })},
	} {
		if _, err := a.VerifyPair(ctx, pair[0], pair[1], r2Usage); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := a.VerifyPair(ctx, idToken(key, nil), accessToken(key, nil), "oci"); err == nil {
		t.Fatal("pair accepted for a usage the issuer does not list")
	}
	session, access := a.issuers[0].session, a.issuers[0].access
	a.issuers[0].session, a.issuers[0].access = nil, nil
	if _, err := a.VerifyPair(ctx, idToken(key, nil), accessToken(key, nil), r2Usage); err == nil {
		t.Fatal("issuer without pair verifiers accepted a pair")
	}
	a.issuers[0].session, a.issuers[0].access = session, access

	handler := NewSTSHandler(a, nil, 1, slog.New(slog.NewJSONHandler(new(bytes.Buffer), nil)))
	r2, err := cloudflare.NewR2(a.cloudflare.Account, "test-key", "parent-secret")
	if err != nil {
		t.Fatal(err)
	}
	handler.cf = &cloudflareBroker{r2: r2, capacity: make(chan struct{}, 1)}
	body := fmt.Sprintf(`{"account":%q,"r2":{"bucket":"any-bucket","actions":["GetObject"]}}`, a.cloudflare.Account)
	exchange := func(access []string) int {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, r2Path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+idToken(key, nil))
		req.Header.Set("Content-Type", "application/json")
		for _, v := range access {
			req.Header.Add(accessTokenHeader, v)
		}
		handler.ServeHTTP(w, req)
		return w.Code
	}
	if code := exchange([]string{accessToken(key, nil)}); code != http.StatusOK {
		t.Fatalf("pair exchange: %d", code)
	}
	if code := exchange(nil); code != http.StatusUnauthorized {
		t.Fatalf("expired ID token alone: %d", code)
	}
	if code := exchange([]string{accessToken(key, nil), accessToken(key, nil)}); code != http.StatusUnauthorized {
		t.Fatalf("two access tokens: %d", code)
	}
}
