package forge

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sphr2k/forge/internal/forge/domain"
	"github.com/sphr2k/forge/internal/forge/githubapp"
)

type fakeIssuer struct {
	calls atomic.Int32
	err   error
}

func (f *fakeIssuer) Issue(_ context.Context, r domain.TokenRequest) (githubapp.IssuedToken, error) {
	n := f.calls.Add(1)
	return githubapp.IssuedToken{Value: fmt.Sprintf("test-token-%d", n), TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour), Scope: r.Scope, Permissions: r.Permissions}, f.err
}
func encodePart(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

const subjectClaim = "sub"
const issuerClaim = "iss"
const groupClaim = "groups"
const adminGroup = "example-admins"
const issuedClaim = "iat"

func signTestJWT(t *testing.T, key *rsa.PrivateKey, issuer, audience string) string {
	t.Helper()
	return signClaims(t, key, map[string]any{issuerClaim: issuer, audClaim: audience, subjectClaim: "user-test", groupClaim: []string{adminGroup}, issuedClaim: time.Now().Unix(), expiryClaim: time.Now().Add(time.Hour).Unix()})
}
func signClaims(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	h := encodePart(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "fixture"})
	p := encodePart(claims)
	body := h + "." + p
	sum := sha256.Sum256([]byte(body))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return body + "." + base64.RawURLEncoding.EncodeToString(sig)
}
func TestSTSJWTBoundaryAndExchange(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var url string
	oidc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_, _ = fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q,"authorization_endpoint":%q,"response_types_supported":["id_token"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}`, url, url+"/keys", url+"/authorize")
		case "/keys":
			e := big.NewInt(int64(key.E)).Bytes()
			_, _ = fmt.Fprintf(w, `{"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":"fixture","n":%q,"e":%q}]}`, base64.RawURLEncoding.EncodeToString(key.N.Bytes()), base64.RawURLEncoding.EncodeToString(e))
		default:
			w.WriteHeader(404)
		}
	}))
	defer oidc.Close()
	url = oidc.URL
	cfg := fmt.Sprintf(`apiVersion: forge/v1
issuers:
  - {id: registry, issuer: %s, audiences: [oci-only], usages: [oci]}
  - {id: sts, issuer: %s, audiences: [sts-only], usages: [sts]}
principals:
  - id: human
    issuer: sts
    condition: "'example-admins' in claims.groups"
grants:
  - principal: human
    github:
      scope: {owner: sphr2k, repositories: {selection: all}}
      permissions:
        repository: {contents: write, issues: write}
`, url, url)
	path := t.TempDir() + "/policy.yaml"
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := NewAuth(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &fakeIssuer{}
	handler := NewSTSHandler(a, issuer, 2, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	payload := []byte(`{"scope":{"owner":"sphr2k","repositories":{"selection":"selected","names":["homelab"]}},"permissions":{"repository":{"contents":"read"}}}`)
	send := func(token string, body []byte, method string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "http://localhost/v1/sts/github/token", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	t.Run("wrong OCI audience", func(t *testing.T) {
		w := send(signTestJWT(t, key, url, "oci-only"), payload, "POST")
		if w.Code != 401 || issuer.calls.Load() != 0 {
			t.Fatalf("code=%d calls=%d", w.Code, issuer.calls.Load())
		}
	})
	t.Run("valid STS and additive permissions", func(t *testing.T) {
		token := signTestJWT(t, key, url, "sts-only")
		w := send(token, payload, "POST")
		if w.Code != 200 || !strings.Contains(w.Body.String(), "test-token-1") || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
		}
		w = send(token, payload, "POST")
		if w.Code != 200 || !strings.Contains(w.Body.String(), "test-token-2") || issuer.calls.Load() != 2 {
			t.Fatalf("code=%d body=%s calls=%d", w.Code, w.Body.String(), issuer.calls.Load())
		}
	})
	t.Run("invalid permission", func(t *testing.T) {
		body := bytes.ReplaceAll(payload, []byte("contents"), []byte("gists"))
		w := send(signTestJWT(t, key, url, "sts-only"), body, "POST")
		if w.Code != 400 || issuer.calls.Load() != 2 {
			t.Fatalf("code=%d calls=%d", w.Code, issuer.calls.Load())
		}
	})
	t.Run("all with selected-only rights", func(t *testing.T) {
		all := bytes.Replace(payload, []byte(`"selection":"selected","names":["homelab"]`), []byte(`"selection":"all"`), 1)
		w := send(signTestJWT(t, key, url, "sts-only"), all, "POST")
		if w.Code != 200 {
			t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
		}
	})
	t.Run("unknown fields", func(t *testing.T) {
		body := bytes.Replace(payload, []byte(`"contents":"read"`), []byte(`"contents":"read","unexpected":"write"`), 1)
		w := send(signTestJWT(t, key, url, "sts-only"), body, "POST")
		if w.Code != 400 {
			t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
		}
	})
}
