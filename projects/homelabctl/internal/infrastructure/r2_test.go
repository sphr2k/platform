package infrastructure

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/cloudflare-go/v7/option"
)

func TestMintScopedTemporaryCredentials(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/accounts/0123456789abcdef0123456789abcdef/tokens/verify" {
			t.Errorf("unexpected API request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer fixture-api-token" {
			t.Error("missing API authentication")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"success":true,"result":{"id":"parent-id","status":"active"}}`)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	parent := StateCredentials{APIToken: "fixture-api-token", AccessKeyID: "ignored-old-id", SecretAccessKey: "parent-secret-must-not-be-used", Passphrase: "fixture-passphrase"}
	c := Config{BackendURL: "s3://state/oci?endpoint=https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com"}
	got, err := mintStateCredentials(ctx, c, parent, option.WithBaseURL(server.URL+"/"))
	if err != nil {
		t.Fatal(err)
	}
	if got.AccessKeyID != "parent-id" || got.Passphrase != parent.Passphrase || got.APIToken != "" || got.SecretAccessKey == parent.SecretAccessKey {
		t.Fatal("temporary credential isolation failed")
	}
	decoded, err := base64.StdEncoding.DecodeString(got.SessionToken)
	if err != nil {
		t.Fatal(err)
	}
	signed, ok := strings.CutPrefix(string(decoded), "jwt/")
	if !ok {
		t.Fatal("missing R2 session token marker")
	}
	parts := strings.Split(signed, ".")
	if len(parts) != 3 {
		t.Fatal("invalid JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Bucket   string `json:"bucket"`
		Scope    string `json:"scope"`
		Issuer   string `json:"iss"`
		Subject  string `json:"sub"`
		Audience string `json:"aud"`
		Expires  int64  `json:"exp"`
		Paths    struct {
			Prefixes []string `json:"prefixPaths"`
		} `json:"paths"`
	}
	if err = json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Bucket != "state" || claims.Scope != "object-read-write" || claims.Issuer != "parent-id" || claims.Subject != "0123456789abcdef0123456789abcdef" || claims.Audience != "0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com" || len(claims.Paths.Prefixes) != 1 || claims.Paths.Prefixes[0] != "oci/" {
		t.Errorf("incorrect credential scope: %+v", claims)
	}
	deadline, _ := ctx.Deadline()
	if claims.Expires != deadline.Add(5*time.Minute).Unix() {
		t.Error("credential lifetime does not cover operation and cleanup")
	}
	parentHash := sha256.Sum256([]byte(parent.APIToken))
	mac := hmac.New(sha256.New, []byte(hex.EncodeToString(parentHash[:])))
	_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	if !hmac.Equal(signature, mac.Sum(nil)) {
		t.Error("invalid parent signature")
	}
	temporaryHash := sha256.Sum256([]byte(signed))
	if got.SecretAccessKey != hex.EncodeToString(temporaryHash[:]) {
		t.Error("invalid temporary signing key")
	}
}

func TestMintRequiresDeadline(t *testing.T) {
	c := Config{BackendURL: "s3://state/oci?endpoint=https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com"}
	_, err := MintStateCredentials(context.Background(), c, StateCredentials{APIToken: "fixture-token", Passphrase: "fixture"})
	if err == nil {
		t.Fatal("unbounded credential lifetime accepted")
	}
}
