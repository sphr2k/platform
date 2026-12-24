package forge

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/sphr2k/forge/internal/forge/oracle"
)

func oracleExample(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../config/forge/oracle.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestOraclePolicy(t *testing.T) {
	example := oracleExample(t)
	for _, pair := range [][2]string{
		{"audiences: [forge-oracle]", "audiences: [forge-doppler]"},
		{"https://idcs", "http://idcs"},
		{".identity.oraclecloud.com", ".example.com"},
		{".oraclecloud.com", ".oraclecloud.com/path"},
		{"clientId: example-client", "clientId: ''"},
		{"resourceType: github", "resourceType: ''"},
		{"principal: plan", "principal: absent"},
		{"oracle: true", "oracle: true\n    doppler: {project: sample, config: dev}"},
	} {
		if _, _, err := ParsePolicy([]byte(strings.Replace(example, pair[0], pair[1], 1))); err == nil {
			t.Errorf("accepted %q", pair)
		}
	}
}

type fakeOracle struct {
	calls int
	err   error
}

func (f *fakeOracle) Exchange(context.Context, string, string) (oracle.Credential, error) {
	f.calls++
	return oracle.Credential{Token: "private-canary-token", ExpiresAt: time.Now().Add(20 * time.Minute)}, f.err
}

func publicKey(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestOracleExchange(t *testing.T) {
	a, issuers, err := ParsePolicy([]byte(oracleExample(t)))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}
	c := issuers[0].forAudience("forge-oracle")
	a.issuers = []verifiedIssuer{{config: c, verifier: oidc.NewVerifier(c.Issuer, keys, &oidc.Config{ClientID: c.Audiences[0]})}}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	h := NewSTSHandler(a, nil, 1, logger)
	handler := NewHTTPHandler(a, &Upstream{}, h, "https://example.org", logger)

	claims := actionsClaims()
	maps.Copy(claims, map[string]any{
		audClaim: "forge-oracle", "event_name": pullRequestEvent, "ref": "refs/pull/12/merge", "base_ref": "main",
		"workflow_ref": "example/infra/.github/workflows/deploy.yml@refs/pull/12/merge", "repository_visibility": "private",
		"job_workflow_ref": testReusableRef, "job_workflow_sha": testReusableSHA, "run_id": "1", "run_attempt": "1", "check_run_id": "2",
	})
	with := func(name string, value any) map[string]any {
		changed := maps.Clone(claims)
		changed[name] = value
		return changed
	}
	subject := with(audClaim, "oracle")
	send := func(claims, subject map[string]any, key64 string, want int) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"subject_token": signClaims(t, key, subject), "public_key": key64})
		r := httptest.NewRequest(http.MethodPost, oraclePath, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+signClaims(t, key, claims))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("expected %d, got %d", want, w.Code)
		}
		if strings.Contains(w.Body.String(), "private-canary-token") != (want == http.StatusOK) || strings.Contains(logs.String(), "private-canary-token") {
			t.Fatal("token missing or exposed")
		}
	}
	valid := publicKey(t, &key.PublicKey)
	send(claims, subject, valid, http.StatusNotFound)
	if h.ConfigureOracle() == nil {
		t.Fatal("missing client secret accepted")
	}
	f := &fakeOracle{}
	h.oracle = f

	send(with(audClaim, "oracle"), subject, valid, http.StatusUnauthorized)
	for _, name := range []string{"repository_id", "run_id", "run_attempt", "check_run_id", "event_name", "job_workflow_ref"} {
		other := maps.Clone(subject)
		other[name] = "other"
		send(claims, other, valid, http.StatusUnauthorized)
	}
	otherWorkflow := "example/infra/.github/workflows/other.yml@refs/pull/12/merge"
	send(with("workflow_ref", otherWorkflow), subject, valid, http.StatusForbidden)
	send(claims, subject, "invalid", http.StatusBadRequest)
	send(claims, subject, publicKey(t, &ec.PublicKey), http.StatusBadRequest)
	if f.calls != 0 {
		t.Fatal("denied request reached Oracle")
	}
	send(claims, subject, valid, http.StatusOK)
	f.err = errors.New("upstream 401")
	send(claims, subject, valid, http.StatusBadGateway)
	for _, want := range []string{"forge.oracle.exchange", `"plan"`, "allowed", "permission_denied", "invalid_identity", "oracle_upstream_error", "upstream 401"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("missing audit %s", want)
		}
	}
}
