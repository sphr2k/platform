package forge

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sphr2k/forge/internal/forge/cloudflare"
)

const clusterPolicy = `
apiVersion: forge/v1
cloudflare: {account: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}
issuers:
  - id: cluster
    issuer: https://kubernetes.default.svc.cluster.local
    jwksUri: https://jwks.example.invalid/openid/v1/jwks
    audiences: [forge]
    usages: [cloudflare-r2]
principals:
  - {id: neon, issuer: cluster, condition: "claims.sub == 'system:serviceaccount:db:neon'"}
grants:
  - principal: neon
    cloudflare:
      r2: {buckets: [neon], prefix: home/, actions: [GetObject, PutObject]}
  - principal: neon
    cloudflare:
      r2: {buckets: [neon], prefix: home/pageserver/, actions: [DeleteObjects]}
  - principal: neon
    cloudflare:
      r2: {buckets: [neon], prefix: home/short/, actions: [HeadObject], maxTTL: 1h}
`

func TestR2ContainerCredentials(t *testing.T) {
	a, issuers, err := ParsePolicy([]byte(clusterPolicy))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	a.issuers = testIssuers(key, issuers...)
	if _, _, err := ParsePolicy([]byte(strings.Replace(clusterPolicy, "    usages:", "    people: true\n    usages:", 1))); err == nil {
		t.Fatal("issuer with jwksUri accepted people: true")
	}
	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, nil))
	sts := NewSTSHandler(a, nil, 1, log)
	r2, err := cloudflare.NewR2(a.cloudflare.Account, "parent-key", "parent-secret")
	if err != nil {
		t.Fatal(err)
	}
	sts.cf = &cloudflareBroker{r2: r2, capacity: make(chan struct{}, 1)}
	t.Setenv("GHCR_PAT", "unused")
	upstream, err := NewUpstream()
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHTTPHandler(a, upstream, sts, "https://forge.example.invalid", log)
	token := func(sub string) string {
		return signClaims(t, key, map[string]any{
			issuerClaim: issuers[0].Issuer, audClaim: "forge", "sub": sub, expiryClaim: time.Now().Add(time.Hour).Unix(),
		})
	}
	neon := token("system:serviceaccount:db:neon")
	for _, tc := range []struct {
		name, method, path, auth string
		code                     int
		actions                  []string
	}{
		{"grant", http.MethodGet, "neon/home/", neon, 200, []string{"GetObject", "PutObject"}},
		{"narrower prefix adds its grant", http.MethodGet, "neon/home/pageserver/", neon, 200, []string{"GetObject", "PutObject", "DeleteObjects"}},
		{"shortest grant decides", http.MethodGet, "neon/home/short/", neon, 200, []string{"GetObject", "PutObject", "HeadObject"}},
		{"sibling prefix", http.MethodGet, "neon/home2/", neon, 403, nil},
		{"wider prefix", http.MethodGet, "neon/", neon, 403, nil},
		{"no directory boundary", http.MethodGet, "neon/home/pageserver", neon, 403, nil},
		{"navigation", http.MethodGet, "neon/home/../other/", neon, 403, nil},
		{"other bucket", http.MethodGet, "other/home/", neon, 403, nil},
		{"other identity", http.MethodGet, "neon/home/", token("system:serviceaccount:db:other"), 403, nil},
		{"bearer scheme", http.MethodGet, "neon/home/", "Bearer " + neon, 401, nil},
		{"no identity", http.MethodGet, "neon/home/", "", 401, nil},
		{"wrong method", http.MethodPost, "neon/home/", neon, 404, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, r2ContainerPrefix+tc.path, nil)
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != tc.code {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.code, w.Body)
			}
			if tc.code != http.StatusOK {
				return
			}
			var got struct {
				AccessKeyID     string `json:"AccessKeyId"`
				SecretAccessKey string
				Token           string
				Expiration      time.Time
			}
			d := json.NewDecoder(w.Body)
			d.DisallowUnknownFields()
			if err := d.Decode(&got); err != nil {
				t.Fatal(err)
			}
			ttl := r2ContainerTTL
			if slices.Contains(tc.actions, "HeadObject") {
				ttl = time.Hour
			}
			if left := time.Until(got.Expiration); got.AccessKeyID == "" || got.SecretAccessKey == "" || left > ttl || left < ttl-time.Minute {
				t.Fatalf("incomplete credentials or unexpected expiration %s", got.Expiration)
			}
			session, err := base64.StdEncoding.DecodeString(got.Token)
			if err != nil {
				t.Fatal(err)
			}
			payload, err := base64.RawURLEncoding.DecodeString(strings.Split(string(session), ".")[1])
			if err != nil {
				t.Fatal(err)
			}
			var claims struct {
				Bucket  string
				Actions []string
				Paths   struct{ PrefixPaths []string }
			}
			if err := json.Unmarshal(payload, &claims); err != nil {
				t.Fatal(err)
			}
			if claims.Bucket+"/"+claims.Paths.PrefixPaths[0] != tc.path || !slices.Equal(claims.Actions, tc.actions) {
				t.Fatalf("session covers %+v", claims)
			}
			if strings.Contains(logs.String(), got.Token) || strings.Contains(logs.String(), got.SecretAccessKey) || strings.Contains(logs.String(), neon) {
				t.Fatal("audit disclosed credentials")
			}
		})
	}
}
