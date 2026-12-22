package forge

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/go-containerregistry/pkg/name"
)

const (
	googleClient = "000000000000-example.apps.googleusercontent.com"
	googleGroup  = "example-admins@example.com"
	googlePerson = "100000000000000000001"
	googleAccess = "opaque-access_token/of.this-login"
	memberAnswer = `{"isMember": true}`
	otherAnswer  = `{"isMember": false}`
)

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func httpAnswer(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

// googleFixture is the example policy with a local signing key and a scripted Admin SDK.
type googleFixture struct {
	t        *testing.T
	auth     *Auth
	key      *rsa.PrivateKey
	requests []*http.Request
	answer   func(*http.Request) (*http.Response, error)
}

func newGoogleFixture(t *testing.T) *googleFixture {
	t.Helper()
	data, err := os.ReadFile("../../config/forge/google.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	auth, issuers, err := ParsePolicy(data)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}
	for _, c := range issuers {
		auth.issuers = append(auth.issuers, verifiedIssuer{
			config: c, verifier: oidc.NewVerifier(c.Issuer, keys, &oidc.Config{ClientID: c.Audiences[0]}),
		})
	}
	f := &googleFixture{t: t, auth: auth, key: key}
	f.reply(http.StatusOK, memberAnswer)
	auth.google.client.Transport = roundTripper(func(r *http.Request) (*http.Response, error) {
		f.requests = append(f.requests, r)
		return f.answer(r)
	})
	return f
}

func (f *googleFixture) reply(status int, body string) {
	f.answer = func(*http.Request) (*http.Response, error) { return httpAnswer(status, body), nil }
}

func accessHash(access string) string {
	sum := sha256.Sum256([]byte(access))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func (f *googleFixture) idToken(mutate func(map[string]any)) string {
	c := map[string]any{
		issuerClaim: googleIssuer, audClaim: googleClient, "azp": googleClient, subjectClaim: googlePerson,
		"hd": "example.com", "email": "person@example.com", "email_verified": true, "at_hash": accessHash(googleAccess),
		issuedClaim: time.Now().Unix(), expiryClaim: time.Now().Add(time.Hour).Unix(),
	}
	if mutate != nil {
		mutate(c)
	}
	return signClaims(f.t, f.key, c)
}

func set(claim string, value any) func(map[string]any) {
	return func(c map[string]any) { c[claim] = value }
}

func unset(claim string) func(map[string]any) {
	return func(c map[string]any) { delete(c, claim) }
}

func TestGoogleMember(t *testing.T) {
	f := newGoogleFixture(t)
	for usage, principal := range map[string]string{"oci": "admin-oci", githubUsage: "admin-sts"} {
		ident, err := f.auth.verifyGoogle(t.Context(), f.idToken(nil), googleAccess, usage)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.auth.PrincipalIDs(t.Context(), ident); len(got) != 1 || got[0] != principal {
			t.Fatalf("%s principals: %v", usage, got)
		}
	}
	if len(f.requests) != 1 {
		t.Fatalf("%d membership requests, want one for both usages", len(f.requests))
	}
	r := f.requests[0]
	want := "https://admin.googleapis.com/admin/directory/v1/groups/" + googleGroup + "/hasMember/" + googlePerson
	if r.Method != http.MethodGet || r.URL.String() != want || r.Header.Get("Authorization") != "Bearer "+googleAccess {
		t.Fatalf("unexpected membership request: %s %s", r.Method, r.URL)
	}
	if _, err := f.auth.verifyGoogle(t.Context(), f.idToken(nil), googleAccess, r2Usage); !errors.Is(err, errNotGoogle) {
		t.Fatalf("usage without a Google issuer: %v", err)
	}
}

// Every token that is not a complete login of one person at this client fails before Forge asks Google.
func TestGoogleRejectsLogin(t *testing.T) {
	f := newGoogleFixture(t)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	trusted := f.key
	f.key = other
	forged := f.idToken(nil)
	f.key = trusted

	for name, pair := range map[string][2]string{
		"wrong audience":                 {f.idToken(set(audClaim, "other.apps.googleusercontent.com")), googleAccess},
		"second audience":                {f.idToken(set(audClaim, []string{googleClient, "other"})), googleAccess},
		"requested by another client":    {f.idToken(set("azp", "other.apps.googleusercontent.com")), googleAccess},
		"wrong issuer":                   {f.idToken(set(issuerClaim, "https://issuer.example")), googleAccess},
		"wrong hosted domain":            {f.idToken(set("hd", "other.example")), googleAccess},
		"no hosted domain":               {f.idToken(unset("hd")), googleAccess},
		"unverified email":               {f.idToken(set("email_verified", false)), googleAccess},
		"no email verification":          {f.idToken(unset("email_verified")), googleAccess},
		"no subject":                     {f.idToken(unset(subjectClaim)), googleAccess},
		"subject is a path":              {f.idToken(set(subjectClaim, "../x")), googleAccess},
		"expired":                        {f.idToken(set(expiryClaim, time.Now().Add(-time.Minute).Unix())), googleAccess},
		"forged signature":               {forged, googleAccess},
		"no at_hash":                     {f.idToken(unset("at_hash")), googleAccess},
		"access token of another person": {f.idToken(nil), "opaque-another-person"},
		"access token of another client": {f.idToken(set("at_hash", accessHash("opaque-this-client"))), "opaque-another-client"},
		"ID token as access token":       {f.idToken(nil), f.idToken(nil)},
		"no access token":                {f.idToken(nil), ""},
	} {
		if _, err := f.auth.VerifyPair(t.Context(), pair[0], pair[1], githubUsage); err == nil {
			t.Errorf("STS accepted: %s", name)
		}
		if _, err := f.auth.VerifyOCI(t.Context(), pair[0], pair[1]); err == nil {
			t.Errorf("OCI accepted: %s", name)
		}
	}
	if len(f.requests) != 0 {
		t.Fatalf("%d membership requests for rejected logins", len(f.requests))
	}
}

// Membership comes only from Google's answer. A groups claim cannot replace it.
func TestGoogleNonMember(t *testing.T) {
	f := newGoogleFixture(t)
	f.reply(http.StatusOK, otherAnswer)
	for range 2 {
		ident, err := f.auth.VerifyPair(t.Context(), f.idToken(set(groupClaim, []string{googleGroup})), googleAccess, githubUsage)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.auth.PrincipalIDs(t.Context(), ident); len(got) != 0 {
			t.Fatalf("non-member principals: %v", got)
		}
	}
	if len(f.requests) != 2 {
		t.Fatalf("%d membership requests, want a fresh one each time", len(f.requests))
	}
}

func TestGoogleLookupFailsClosed(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(previous)

	f := newGoogleFixture(t)
	static := func(status int, body string) func(*http.Request) (*http.Response, error) {
		return func(*http.Request) (*http.Response, error) { return httpAnswer(status, body), nil }
	}
	for name, answer := range map[string]func(*http.Request) (*http.Response, error){
		"unauthorized":  static(http.StatusUnauthorized, memberAnswer),
		"forbidden":     static(http.StatusForbidden, memberAnswer),
		"not found":     static(http.StatusNotFound, memberAnswer),
		"rate limited":  static(http.StatusTooManyRequests, memberAnswer),
		"server error":  static(http.StatusInternalServerError, memberAnswer),
		"other success": static(http.StatusAccepted, memberAnswer),
		"empty":         static(http.StatusOK, ""),
		"not JSON":      static(http.StatusOK, "<html>"),
		"no answer":     static(http.StatusOK, "{}"),
		"null answer":   static(http.StatusOK, `{"isMember": null}`),
		"text answer":   static(http.StatusOK, `{"isMember": "true"}`),
		"trailing data": static(http.StatusOK, memberAnswer+memberAnswer),
		"oversized":     static(http.StatusOK, `{"x":"`+strings.Repeat("a", 5000)+`","isMember":true}`),
		"connection error": func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("dial " + r.Header.Get("Authorization"))
		},
		"redirect": func(r *http.Request) (*http.Response, error) {
			if r.URL.Host != "admin.googleapis.com" {
				return httpAnswer(http.StatusOK, memberAnswer), nil
			}
			resp := httpAnswer(http.StatusFound, "")
			resp.Header.Set("Location", "https://elsewhere.example/")
			return resp, nil
		},
	} {
		f.requests, f.answer = nil, answer
		for range 2 {
			if _, err := f.auth.VerifyPair(t.Context(), f.idToken(nil), googleAccess, githubUsage); err == nil {
				t.Errorf("%s accepted", name)
			} else if strings.Contains(err.Error(), googleAccess) {
				t.Errorf("%s: error carries the access token", name)
			}
		}
		if len(f.requests) != 2 {
			t.Errorf("%s: %d requests, want 2 without redirects or caching", name, len(f.requests))
		}
	}
	if logs.Len() == 0 || strings.Contains(logs.String(), googleAccess) || strings.Contains(logs.String(), googlePerson) {
		t.Fatalf("lookup failures must be logged without tokens or persons: %s", logs.String())
	}
}

func TestGoogleLookupTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newGoogleFixture(t)
		f.answer = func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		}
		started := time.Now()
		if _, err := f.auth.VerifyPair(t.Context(), f.idToken(nil), googleAccess, githubUsage); err == nil {
			t.Fatal("login accepted without an answer")
		}
		if waited := time.Since(started); waited != googleLookupTimeout {
			t.Fatalf("waited %v", waited)
		}
	})
}

func TestGoogleMemberCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newGoogleFixture(t)
		verify := func(mutate func(map[string]any), access string) error {
			_, err := f.auth.VerifyPair(t.Context(), f.idToken(mutate), access, githubUsage)
			return err
		}
		if err := verify(nil, googleAccess); err != nil {
			t.Fatal(err)
		}
		f.reply(http.StatusServiceUnavailable, "")
		time.Sleep(googleMemberTTL - time.Second)
		if err := verify(nil, googleAccess); err != nil || len(f.requests) != 1 {
			t.Fatalf("positive answer not reused: %v, %d requests", err, len(f.requests))
		}
		if verify(nil, "opaque-another-login") == nil {
			t.Fatal("cached person accepted with a foreign access token")
		}
		if verify(set(subjectClaim, "100000000000000000002"), googleAccess) == nil {
			t.Fatal("cached answer used for another person")
		}
		if _, err := f.auth.google.member(t.Context(), googleMembership{"other@example.com", googlePerson}, googleAccess); err == nil {
			t.Fatal("cached answer used for another group")
		}
		time.Sleep(time.Second)
		if verify(nil, googleAccess) == nil {
			t.Fatal("expired answer reused")
		}
	})
}

func TestGoogleHTTP(t *testing.T) {
	f := newGoogleFixture(t)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	issuer := &fakeIssuer{}
	registry, err := name.NewRegistry("ghcr.io")
	if err != nil {
		t.Fatal(err)
	}
	var proxied []*http.Request
	upstream := &Upstream{
		registry: registry,
		client: roundTripper(func(r *http.Request) (*http.Response, error) {
			proxied = append(proxied, r)
			return httpAnswer(http.StatusOK, "{}"), nil
		}),
		tokens: map[string]cachedToken{"repository:example/app:pull": {value: "upstream", expires: time.Now().Add(time.Hour)}},
	}
	handler := NewHTTPHandler(f.auth, upstream, NewSTSHandler(f.auth, issuer, 1, logger), "https://forge.example.invalid", logger)
	const body = `{"scope":{"owner":"example","repositories":{"selection":"selected","names":["app"]}},"permissions":{"repository":{"contents":"read"}}}`
	sts := func(body, access string) int {
		req := httptest.NewRequest(http.MethodPost, "/v1/sts/github/token", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+f.idToken(nil))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Groups", googleGroup)
		if access != "" {
			req.Header.Set(accessTokenHeader, access)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code
	}
	oci := func(password string) int {
		req := httptest.NewRequest(http.MethodGet, "/v2/example/app/manifests/latest", nil)
		req.SetBasicAuth("oidc", password)
		req.Header.Set(accessTokenHeader, googleAccess)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code
	}

	f.reply(http.StatusOK, otherAnswer)
	if code := sts(body, googleAccess); code != http.StatusForbidden {
		t.Fatalf("STS non-member: %d", code)
	}
	if code := sts(strings.Replace(body, "{", `{"groups":["`+googleGroup+`"],`, 1), googleAccess); code != http.StatusBadRequest {
		t.Fatalf("STS group in the request: %d", code)
	}
	if code := oci(f.idToken(nil) + ":" + googleAccess); code != http.StatusForbidden {
		t.Fatalf("OCI non-member: %d", code)
	}
	f.reply(http.StatusForbidden, "")
	if code := sts(body, googleAccess); code != http.StatusUnauthorized {
		t.Fatalf("STS failed lookup: %d", code)
	}
	if code := oci(f.idToken(nil) + ":" + googleAccess); code != http.StatusUnauthorized {
		t.Fatalf("OCI failed lookup: %d", code)
	}
	if issuer.calls.Load() != 0 || len(proxied) != 0 {
		t.Fatalf("rejected logins reached an upstream: %d, %d", issuer.calls.Load(), len(proxied))
	}

	f.reply(http.StatusOK, memberAnswer)
	if code := sts(body, googleAccess); code != http.StatusOK {
		t.Fatalf("STS member: %d", code)
	}
	if code := sts(body, ""); code != http.StatusUnauthorized {
		t.Fatalf("STS without access token: %d", code)
	}
	if code := oci(f.idToken(nil) + ":" + googleAccess); code != http.StatusOK || len(proxied) != 1 {
		t.Fatalf("OCI member: %d, %d proxied requests", code, len(proxied))
	}
	if h := proxied[0].Header; h.Get("Authorization") != "Bearer upstream" || h.Get(accessTokenHeader) != "" {
		t.Fatal("Google tokens crossed the registry boundary")
	}
	if code := oci(f.idToken(nil)); code != http.StatusUnauthorized {
		t.Fatalf("OCI without access token: %d", code)
	}
}

// Registry issuers without a Google check keep accepting an ID token only.
func TestOCIRejectsPairOfOtherIssuers(t *testing.T) {
	f := newGoogleFixture(t)
	for i := range f.auth.issuers {
		f.auth.issuers[i].config.Google = nil
		f.auth.issuers[i].session, f.auth.issuers[i].access = f.auth.issuers[i].verifier, f.auth.issuers[i].verifier
	}
	if _, err := f.auth.VerifyOCI(t.Context(), f.idToken(nil), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.auth.VerifyOCI(t.Context(), f.idToken(nil), googleAccess); err == nil {
		t.Fatal("pair accepted")
	}
	if len(f.requests) != 0 {
		t.Fatal("membership requested for an issuer without opt-in")
	}
}

func TestGooglePolicyValidation(t *testing.T) {
	data, err := os.ReadFile("../../config/forge/google.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	valid := string(data)
	const google = "google: {hostedDomain: example.com, group: example-admins@example.com}"
	for name, policy := range map[string]string{
		"other issuer":            strings.ReplaceAll(valid, "https://accounts.google.com", "https://issuer.example"),
		"static keys":             strings.ReplaceAll(valid, "usages: [oci]", "usages: [oci]\n    jwksUri: https://keys.example/jwks"),
		"no hosted domain":        strings.ReplaceAll(valid, "hostedDomain: example.com, ", ""),
		"no group":                strings.ReplaceAll(valid, ", group: example-admins@example.com", ""),
		"group is a path":         strings.ReplaceAll(valid, "group: example-admins@example.com", "group: a/../b@example.com"),
		"unknown field":           strings.ReplaceAll(valid, "hostedDomain:", "domain: x, hostedDomain:"),
		"audience without check":  strings.Replace(valid, google, "", 1),
		"audience, other group":   strings.Replace(valid, "group: example-admins@", "group: others@", 1),
		"OCI together with STS":   strings.Replace(valid, "usages: [oci]", "usages: [oci, sts]", 1),
		"grant for another usage": strings.Replace(valid, "issuer: google-oci", "issuer: google-sts", 1),
	} {
		if policy == valid {
			t.Fatalf("%s: case does not change the policy", name)
		}
		if _, _, err := ParsePolicy([]byte(policy)); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}
