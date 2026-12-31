package forge

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// testIssuers verifies like NewAuth, but with a fixed key instead of discovery.
func testIssuers(key *rsa.PrivateKey, issuers ...IssuerConfig) []verifiedIssuer {
	keys := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}
	var result []verifiedIssuer
	for _, c := range issuers {
		result = append(result, c.verified(keySetVerifier(c.Issuer, keys))...)
	}
	return result
}

func signKubernetesTestJWT(t *testing.T, key *rsa.PrivateKey, issuer, audience, subject string) string {
	t.Helper()
	header := encodePart(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "fixture"})
	payload := encodePart(map[string]any{
		"iss": issuer, "aud": audience, "sub": subject,
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	})
	data := header + "." + payload
	hash := sha256.Sum256([]byte(data))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return data + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func TestKubernetesIssuerIndependentJWKSURI(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	var requests atomic.Int32
	jwks := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/openid/v1/jwks" {
			t.Errorf("unexpected OIDC discovery request: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/jwk-set+json")
		e := big.NewInt(int64(key.E)).Bytes()
		_, _ = fmt.Fprintf(w,
			`{"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":"fixture","n":%q,"e":%q}]}`,
			base64.RawURLEncoding.EncodeToString(key.N.Bytes()), base64.RawURLEncoding.EncodeToString(e))
	}))
	defer jwks.Close()

	const issuer = "https://kubernetes.default.svc.cluster.local"
	policy := fmt.Sprintf(`apiVersion: forge/v1
issuers:
  - id: kubernetes
    issuer: %s
    jwksUri: %s/openid/v1/jwks
    audiences: [forge-imageguard]
    usages: [oci]
principals:
  - id: imageguard
    issuer: kubernetes
    condition: "claims.sub == 'system:serviceaccount:homelab-system:imageguard-controller'"
grants:
  - principal: imageguard
    oci: {repositories: ['sphr2k/sample'], actions: [pull]}
`, issuer, jwks.URL)
	file := t.TempDir() + "/forge.yaml"
	if err := os.WriteFile(file, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}

	ctx := oidc.ClientContext(context.Background(), jwks.Client())
	auth, err := NewAuth(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 0 {
		t.Fatal("configured JWKS should not require discovery at startup")
	}

	const imageguardSA = "system:serviceaccount:homelab-system:imageguard-controller"
	valid := signKubernetesTestJWT(t, key, issuer, "forge-imageguard", imageguardSA)
	identity, err := auth.VerifyFor(ctx, valid, "oci")
	if err != nil {
		t.Fatalf("valid Kubernetes issuer JWT rejected: %v", err)
	}
	if !auth.Allowed(ctx, identity, "sphr2k/sample", "pull") {
		t.Fatal("expected ImageGuard pull grant")
	}
	if auth.Allowed(ctx, identity, "sphr2k/sample", "push") || auth.Allowed(ctx, identity, "sphr2k/other", "pull") {
		t.Fatal("grant escaped repository/action scope")
	}
	otherSubject, err := auth.VerifyFor(ctx, signKubernetesTestJWT(t, key, issuer, "forge-imageguard", "system:serviceaccount:default:other"), "oci")
	if err != nil || auth.Allowed(ctx, otherSubject, "sphr2k/sample", "pull") {
		t.Fatal("non-ImageGuard service account must be denied")
	}

	if requests.Load() == 0 {
		t.Fatal("JWKS endpoint was never requested")
	}
	if _, err := auth.VerifyFor(ctx, signKubernetesTestJWT(t, key, issuer, "sts-only", imageguardSA), "oci"); err == nil {
		t.Fatal("wrong audience must be denied")
	}
	if _, err := auth.VerifyFor(ctx, signKubernetesTestJWT(t, key, "https://different-issuer", "forge-imageguard", imageguardSA), "oci"); err == nil {
		t.Fatal("wrong issuer must be denied")
	}
	if _, err := auth.VerifyFor(ctx, valid, "sts"); err == nil {
		t.Fatal("Kubernetes OCI issuer must not be accepted by STS")
	}

	// Deny a correctly signed token from another key.
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.VerifyFor(ctx, signKubernetesTestJWT(t, other, issuer, "forge-imageguard", imageguardSA), "oci"); err == nil {
		t.Fatal("wrong signing key must be denied")
	}
}

func TestJWKSURIValidation(t *testing.T) {
	const valid = `apiVersion: forge/v1
issuers:
  - {id: kubernetes, issuer: https://kubernetes.default.svc.cluster.local, audiences: [forge-imageguard], usages: [oci]}
principals:
  - {id: imageguard, issuer: kubernetes, condition: "claims.sub == 'imageguard'"}
grants:
  - principal: imageguard
    oci: {repositories: [sphr2k/sample], actions: [pull]}
`
	for name, uri := range map[string]string{
		"http":     "http://example.com/jwks",
		"relative": "/openid/v1/jwks",
		"userinfo": "https://user:pass@example.com/jwks",
		"fragment": "https://example.com/jwks#secret",
		"query":    "https://example.com/jwks?key=secret",
		"invalid":  "https://",
	} {
		t.Run(name, func(t *testing.T) {
			policy := strings.Replace(valid, "usages: [oci]}", "usages: [oci], jwksUri: "+uri+"}", 1)
			if _, _, err := ParsePolicy([]byte(policy)); err == nil {
				t.Fatalf("accepted unsafe jwksUri %q", uri)
			}
		})
	}
}
