package cloudflare

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func TestStateCredentialAtFakeR2(t *testing.T) {
	const parentSecret = "synthetic-64-byte-parent-key-for-r2-credential-verification-test"
	r2, err := NewR2(r2TestAccount, r2TestKeyID, parentSecret)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Unix(1_700_000_000, 0)
	r2.now = func() time.Time { return started }
	const prefix = "production/network/"
	grant := R2Grant{r2TestBucket, prefix, []string{"HeadObject", "GetObject", "PutObject", "DeleteObject"}}
	issued, err := r2.IssueState(grant, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	credential := issued.(r2Credentials)
	now := started
	objects := map[string]string{}
	const host = r2TestAccount + ".r2.cloudflarestorage.com"
	// Model only documented signed-claim, object and conditional-write behavior.
	// This fixture verifies the compact JWT and uses its claims for authorization.
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Amz-Security-Token"))
		signed, prefixed := strings.CutPrefix(string(raw), "jwt/")
		digest := sha256.Sum256([]byte(signed))
		if err != nil || !prefixed || r.Header.Get("Test-Access-Key") != r2TestKeyID ||
			r.Header.Get("Test-Derived-Key") != hex.EncodeToString(digest[:]) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		jwt, err := jose.ParseSignedCompact(signed, []jose.SignatureAlgorithm{jose.HS256})
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		payload, err := jwt.Verify([]byte(parentSecret))
		var claims struct {
			Subject  string   `json:"sub"`
			Issuer   string   `json:"iss"`
			Audience string   `json:"aud"`
			IssuedAt int64    `json:"iat"`
			Expires  int64    `json:"exp"`
			Bucket   string   `json:"bucket"`
			Scope    string   `json:"scope"`
			Actions  []string `json:"actions"`
			Paths    struct {
				Prefixes []string `json:"prefixPaths"`
				Objects  []string `json:"objectPaths"`
			} `json:"paths"`
		}
		bucket, object, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		action := map[string]string{
			http.MethodHead: "HeadObject", http.MethodGet: "GetObject",
			http.MethodPut: "PutObject", http.MethodDelete: "DeleteObject",
		}[r.Method]
		if err != nil || json.Unmarshal(payload, &claims) != nil || claims.Scope != "" ||
			len(claims.Paths.Prefixes) != 1 || len(claims.Paths.Objects) != 0 ||
			claims.Subject != r2TestAccount || claims.Issuer != r2TestKeyID || claims.Audience != r.Host ||
			claims.IssuedAt > now.Unix() || claims.Expires <= now.Unix() ||
			bucket != claims.Bucket || object == "" || !strings.HasPrefix(object, claims.Paths.Prefixes[0]) ||
			!slices.Contains(claims.Actions, action) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		value, exists := objects[object]
		switch r.Method {
		case http.MethodHead, http.MethodGet:
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.Method == http.MethodGet {
				_, _ = io.WriteString(w, value)
			}
		case http.MethodPut:
			if r.Header.Get("If-None-Match") == "*" && exists {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			body, _ := io.ReadAll(r.Body)
			objects[object] = string(body)
		case http.MethodDelete:
			delete(objects, object)
			w.WriteHeader(http.StatusNoContent)
		}
	})
	call := func(method, path, body string, onlyIfMissing bool, wantCode int, wantBody string) {
		t.Helper()
		req := httptest.NewRequest(method, "https://"+host+"/"+path, strings.NewReader(body))
		req.Header.Set("X-Amz-Security-Token", credential.SessionToken)
		req.Header.Set("Test-Access-Key", credential.AccessKeyID)
		req.Header.Set("Test-Derived-Key", credential.SecretAccessKey)
		if onlyIfMissing {
			req.Header.Set("If-None-Match", "*")
		}
		response := httptest.NewRecorder()
		upstream.ServeHTTP(response, req)
		if response.Code != wantCode || response.Body.String() != wantBody {
			t.Fatalf("%s %s got status %d and body %q, want %d and %q", method, path, response.Code, response.Body.String(), wantCode, wantBody)
		}
	}
	state := r2TestBucket + "/" + prefix + "terraform.tfstate"
	lock := state + ".tflock"
	call(http.MethodPut, lock, "holder", true, 200, "")
	call(http.MethodPut, lock, "other-holder", true, 412, "")
	call(http.MethodGet, lock, "", false, 200, "holder")
	call(http.MethodPut, state, "state", false, 200, "")
	call(http.MethodHead, state, "", false, 200, "")
	call(http.MethodGet, state, "", false, 200, "state")
	call(http.MethodDelete, lock, "", false, 204, "")
	call(http.MethodGet, lock, "", false, 404, "")
	call(http.MethodGet, r2OtherBucket+"/"+prefix+"terraform.tfstate", "", false, 403, "")
	call(http.MethodPut, r2TestBucket+"/production/network-other/terraform.tfstate", "unrelated", false, 403, "")
	call(http.MethodGet, r2TestBucket+"/production/terraform.tfstate", "", false, 403, "")
	call(http.MethodDelete, r2TestBucket, "", false, 403, "")
	call(http.MethodGet, r2TestBucket+"?list-type=2", "", false, 403, "")
	now = started.Add(time.Hour - time.Second)
	call(http.MethodGet, state, "", false, 200, "state")
	now = credential.ExpiresAt
	if !now.Equal(started.Add(time.Hour)) {
		t.Fatal("wrong expiration")
	}
	call(http.MethodGet, state, "", false, 403, "")
}

func TestStateIssuerRefusesUnenforceableRequest(t *testing.T) {
	r2, err := NewR2(r2TestAccount, r2TestKeyID, r2TestSecret)
	if err != nil {
		t.Fatal(err)
	}
	g := R2Grant{r2TestBucket, r2JobPrefix, []string{r2TestGet}}
	if got, err := r2.Issue(g, R2Limit+time.Second); got != nil || err == nil {
		t.Fatal("ordinary issuer accepted a lifetime above Cloudflare's limit")
	}
	for _, request := range []struct {
		grant R2Grant
		ttl   time.Duration
	}{
		{g, time.Hour + time.Second},
		{g, time.Hour - time.Millisecond},
		{R2Grant{r2TestBucket, "", g.Actions}, time.Hour},
		{R2Grant{r2TestBucket, r2JobPrefix, []string{"ListObjectsV2"}}, time.Hour},
		{R2Grant{r2TestBucket, r2JobPrefix, []string{"DeleteBucket"}}, time.Hour},
	} {
		if got, err := r2.IssueState(request.grant, request.ttl); got != nil || err == nil {
			t.Fatal("state issuer returned credentials for an unenforceable scope or expiry")
		}
	}
}
