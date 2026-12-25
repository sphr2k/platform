package kubernetesauth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"github.com/zalando/go-keyring"
)

type memoryKeyring struct {
	values    map[string]string
	getErr    error
	setErr    error
	deleteErr error
}

func (m *memoryKeyring) Get(service, user string) (string, error) {
	if m.getErr != nil {
		return "", m.getErr
	}
	value, ok := m.values[service+"\x00"+user]
	if !ok {
		return "", keyring.ErrNotFound
	}
	return value, nil
}

func (m *memoryKeyring) Set(service, user, password string) error {
	if m.setErr != nil {
		return m.setErr
	}
	if m.values == nil {
		m.values = map[string]string{}
	}
	m.values[service+"\x00"+user] = password
	return nil
}

func (m *memoryKeyring) Delete(service, user string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	delete(m.values, service+"\x00"+user)
	return nil
}

func (m *memoryKeyring) DeleteAll(service string) error {
	for key := range m.values {
		if strings.HasPrefix(key, service+"\x00") {
			delete(m.values, key)
		}
	}
	return nil
}

func (m *memoryKeyring) ListUsers(service string) ([]string, error) {
	var users []string
	for key := range m.values {
		if user, ok := strings.CutPrefix(key, service+"\x00"); ok {
			users = append(users, user)
		}
	}
	return users, nil
}

func newOAuthTestServer(t *testing.T, tokenHandler http.HandlerFunc) *httptest.Server {
	t.Helper()
	var base string
	mux := http.NewServeMux()
	mux.HandleFunc("/resource", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+base+`/metadata"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/metadata", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"resource": base + "/resource", "authorization_servers": []string{base}})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
			"registration_endpoint": base + "/register", "code_challenge_methods_supported": []string{"S256"},
			"scopes_supported": []string{"openid", "email", "offline_access"},
		})
	})
	mux.HandleFunc("/register", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"client_id":"public-client"}`)
	})
	if tokenHandler != nil {
		mux.HandleFunc("/token", tokenHandler)
	}
	server := httptest.NewServer(mux)
	base = server.URL
	t.Cleanup(server.Close)
	return server
}

func TestDiscoverUsesRFC9728AndRFC8414(t *testing.T) {
	var base string
	mux := http.NewServeMux()
	mux.HandleFunc("/resource", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+base+`/metadata"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/metadata", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"resource":              base + "/resource",
			"authorization_servers": []string{base},
		})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                base,
			"authorization_endpoint":                base + "/authorize",
			"token_endpoint":                        base + "/token",
			"registration_endpoint":                 base + "/register",
			"jwks_uri":                              base + "/jwks",
			"response_types_supported":              []string{"code"},
			"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
			"token_endpoint_auth_methods_supported": []string{"none"},
			"code_challenge_methods_supported":      []string{"S256"},
			"scopes_supported":                      []string{"openid", "email", "offline_access"},
		})
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	base = server.URL

	client := Client{
		Resource:   base + "/resource",
		HTTPClient: server.Client(),
	}
	discovered, err := client.discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if discovered.protected.Resource != client.Resource {
		t.Fatalf("resource = %q, want %q", discovered.protected.Resource, client.Resource)
	}
	if discovered.server.Issuer != base {
		t.Fatalf("issuer = %q, want %q", discovered.server.Issuer, base)
	}
	if !slices.Equal(discovered.scopes, []string{"openid", "email", "offline_access"}) {
		t.Fatalf("scopes = %v", discovered.scopes)
	}
}

func TestDesiredScopesOnlyRequestsSupportedIdentityScopes(t *testing.T) {
	got := desiredScopes([]string{"foo", "groups", "openid", "email"})
	want := []string{"openid", "email", "groups"}
	if !slices.Equal(got, want) {
		t.Fatalf("scopes = %v, want %v", got, want)
	}
}

func TestMetadataCacheUsesPrivateFile(t *testing.T) {
	client := Client{
		Resource: "https://k8s.example.com",
		CacheDir: t.TempDir(),
	}
	state := cacheState{
		Version:  cacheVersion,
		Resource: client.Resource,
		Issuer:   "https://issuer.example.com",
		ClientID: "client",
	}
	if err := client.saveState(state); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(client.statePath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("cache mode = %o, want 600", info.Mode().Perm())
	}
	parent, err := os.Stat(filepath.Dir(client.statePath()))
	if err != nil {
		t.Fatal(err)
	}
	if parent.Mode().Perm() != 0o700 {
		t.Fatalf("cache directory mode = %o, want 700", parent.Mode().Perm())
	}

}

func TestSaveStateNeverPersistsOAuthTokens(t *testing.T) {
	client := Client{Resource: "https://k8s.example.com", CacheDir: t.TempDir()}
	if err := client.saveState(cacheState{Version: cacheVersion, Resource: client.Resource, ClientID: "client"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(client.statePath())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"access_token", "refresh_token", "token_type", "expiry"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("cache persisted token field/value %q: %s", secret, data)
		}
	}
}

func TestLoadStateScrubsLegacyTokenFields(t *testing.T) {
	client := Client{Resource: "https://k8s.example.com", CacheDir: t.TempDir()}
	if err := os.MkdirAll(client.CacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := `{"version":1,"resource":"https://k8s.example.com","client_id":"client","access_token":"access-secret","refresh_token":"refresh-secret","token_type":"Bearer","expiry":"2026-09-28T19:00:00Z"}`
	if err := os.WriteFile(client.statePath(), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	state, err := client.loadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.ClientID != "client" || state.Resource != client.Resource {
		t.Fatalf("metadata was not retained: %#v", state)
	}
	data, err := os.ReadFile(client.statePath())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"access-secret", "refresh-secret", "access_token", "refresh_token", "token_type", "expiry"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("legacy cache field/value %q was not scrubbed: %s", secret, data)
		}
	}
}

func TestRegisterClientUsesPublicLoopbackRegistration(t *testing.T) {
	var got map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode registration: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"client_id":"public-client"}`)
	}))
	defer server.Close()
	client := Client{CallbackURL: "http://127.0.0.1:8400/callback", HTTPClient: server.Client()}
	clientID, err := client.register(t.Context(), &discoveredOAuth{server: &oauthex.AuthServerMeta{RegistrationEndpoint: server.URL}})
	if err != nil {
		t.Fatal(err)
	}
	if clientID != "public-client" {
		t.Fatalf("client id = %q", clientID)
	}
	if got["token_endpoint_auth_method"] != "none" || !slices.Contains(got["redirect_uris"].([]any), any(client.CallbackURL)) {
		t.Fatalf("registration is not public loopback client metadata: %#v", got)
	}
	if !slices.Contains(got["grant_types"].([]any), any("authorization_code")) || !slices.Contains(got["grant_types"].([]any), any("refresh_token")) {
		t.Fatalf("registration grant types = %#v", got["grant_types"])
	}
}

func TestLoginBindsResourceAndPKCEOnAuthorizationAndExchange(t *testing.T) {
	var resource = "https://k8s-access.example.test"
	var authQuery url.Values
	var exchangeForm url.Values
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse token form: %v", err)
			}
			mu.Lock()
			exchangeForm = r.Form
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"oauth:access","refresh_token":"oauth:refresh","token_type":"Bearer","expires_in":900}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	callbackURL := "http://" + reservation.Addr().String() + "/callback"
	_ = reservation.Close()
	discovered := &discoveredOAuth{
		protected: &oauthex.ProtectedResourceMetadata{Resource: resource},
		server:    &oauthex.AuthServerMeta{AuthorizationEndpoint: server.URL + "/authorize", TokenEndpoint: server.URL + "/token"},
	}
	client := Client{CallbackURL: callbackURL, HTTPClient: server.Client(), Stderr: io.Discard}
	client.OpenBrowser = func(target string) error {
		parsed, err := url.Parse(target)
		if err != nil {
			return err
		}
		authQuery = parsed.Query()
		callback, _ := url.Parse(callbackURL)
		query := callback.Query()
		query.Set("state", authQuery.Get("state"))
		query.Set("code", "test-code")
		callback.RawQuery = query.Encode()
		response, err := http.Get(callback.String())
		if err != nil {
			return err
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return errors.New("OAuth callback rejected")
		}
		return nil
	}
	token, refreshToken, err := client.login(t.Context(), discovered, cacheState{Version: cacheVersion, Resource: resource, ClientID: "public-client"})
	if err != nil {
		t.Fatal(err)
	}
	if authQuery.Get("resource") != resource || authQuery.Get("code_challenge_method") != "S256" || authQuery.Get("code_challenge") == "" {
		t.Fatalf("authorization request is missing resource or PKCE: %v", authQuery)
	}
	mu.Lock()
	form := exchangeForm
	mu.Unlock()
	if form.Get("resource") != resource || form.Get("code") != "test-code" {
		t.Fatalf("token exchange is missing resource or code: %v", form)
	}
	verifierHash := sha256.Sum256([]byte(form.Get("code_verifier")))
	if got := base64.RawURLEncoding.EncodeToString(verifierHash[:]); form.Get("code_verifier") == "" || got != authQuery.Get("code_challenge") {
		t.Fatal("token exchange code_verifier does not match authorization PKCE challenge")
	}
	if token.AccessToken != "oauth:access" || refreshToken != "oauth:refresh" || token.Expiry.IsZero() {
		t.Fatalf("token = %#v, refresh token present = %t", token, refreshToken != "")
	}
}

func TestLoginRejectsInvalidState(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	callbackURL := "http://" + reservation.Addr().String() + "/callback"
	_ = reservation.Close()
	client := Client{CallbackURL: callbackURL, HTTPClient: server.Client(), Stderr: io.Discard}
	client.OpenBrowser = func(target string) error {
		parsed, _ := url.Parse(target)
		callback, _ := url.Parse(callbackURL)
		query := callback.Query()
		query.Set("state", parsed.Query().Get("state")+"forged")
		query.Set("code", "should-not-be-used")
		callback.RawQuery = query.Encode()
		response, err := http.Get(callback.String())
		if err != nil {
			return err
		}
		_ = response.Body.Close()
		return nil
	}
	discovered := &discoveredOAuth{protected: &oauthex.ProtectedResourceMetadata{Resource: "https://k8s-access.example.test"}, server: &oauthex.AuthServerMeta{AuthorizationEndpoint: server.URL + "/authorize", TokenEndpoint: server.URL + "/token"}}
	_, _, err = client.login(t.Context(), discovered, cacheState{ClientID: "client"})
	if err == nil || !strings.Contains(err.Error(), "state mismatch") {
		t.Fatalf("login error = %v, want state mismatch", err)
	}
}

func TestNonInteractiveLoginFailsBeforeRegistration(t *testing.T) {
	var registered bool
	var base string
	mux := http.NewServeMux()
	mux.HandleFunc("/resource", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+base+`/metadata"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/metadata", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"resource": base + "/resource", "authorization_servers": []string{base}})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "registration_endpoint": base + "/register", "code_challenge_methods_supported": []string{"S256"}})
	})
	mux.HandleFunc("/register", func(http.ResponseWriter, *http.Request) { registered = true })
	server := httptest.NewServer(mux)
	defer server.Close()
	base = server.URL
	client := Client{Resource: base + "/resource", CacheDir: t.TempDir(), HTTPClient: server.Client(), Interactive: false}
	_, err := client.GetToken(t.Context())
	if err == nil || !strings.Contains(err.Error(), "interactive OAuth login required") {
		t.Fatalf("GetToken() error = %v, want non-interactive guidance", err)
	}
	if registered {
		t.Fatal("non-interactive invocation registered an OAuth client")
	}
}

func TestGetTokenRefreshesKeyringGrantOnEveryInvocation(t *testing.T) {
	var base string
	var grants []string
	mux := http.NewServeMux()
	mux.HandleFunc("/resource", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+base+`/metadata"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/metadata", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"resource": base + "/resource", "authorization_servers": []string{base}})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "registration_endpoint": base + "/register", "code_challenge_methods_supported": []string{"S256"}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		grants = append(grants, r.Form.Get("grant_type")+":"+r.Form.Get("refresh_token"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"oauth:refreshed","refresh_token":"oauth:rotated","token_type":"Bearer","expires_in":900}`)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	base = server.URL
	now := time.Now().UTC().Truncate(time.Second)
	store := &memoryKeyring{}
	client := Client{Resource: base + "/resource", CacheDir: t.TempDir(), HTTPClient: server.Client(), Interactive: false, Keyring: store}
	if err := client.saveState(cacheState{Version: cacheVersion, Resource: client.Resource, Issuer: base, ClientID: "client"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(keyringService, refreshTokenKey(base, client.Resource, "client"), "oauth:refresh"); err != nil {
		t.Fatal(err)
	}
	client.OpenBrowser = func(string) error { t.Fatal("browser opened during silent refresh"); return nil }
	token, err := client.GetToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if token.AccessToken != "oauth:refreshed" || !token.Expiry.After(now) {
		t.Fatalf("refreshed token = %#v", token)
	}
	second, err := client.GetToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if second.AccessToken != "oauth:refreshed" {
		t.Fatalf("second invocation access token = %q", second.AccessToken)
	}
	if !slices.Equal(grants, []string{"refresh_token:oauth:refresh", "refresh_token:oauth:rotated"}) {
		t.Fatalf("refresh forms = %v", grants)
	}
	state, err := client.loadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.ClientID != "client" || state.Issuer != base {
		t.Fatalf("cached registration metadata = %#v", state)
	}
	rotated, err := store.Get(keyringService, refreshTokenKey(base, client.Resource, "client"))
	if err != nil || rotated != "oauth:rotated" {
		t.Fatalf("rotated refresh token = %q, error = %v", rotated, err)
	}
	data, err := os.ReadFile(client.statePath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "oauth:") || strings.Contains(string(data), "access_token") || strings.Contains(string(data), "refresh_token") {
		t.Fatalf("cache contains OAuth token material: %s", data)
	}
}

func TestRefreshTokenKeyIsStableAndScopedToOAuthIdentity(t *testing.T) {
	key := refreshTokenKey("https://issuer.example", "https://k8s.example", "client")
	if key != refreshTokenKey("https://issuer.example", "https://k8s.example", "client") {
		t.Fatal("refresh-token key is not stable")
	}
	for _, different := range []string{
		refreshTokenKey("https://other-issuer.example", "https://k8s.example", "client"),
		refreshTokenKey("https://issuer.example", "https://other-k8s.example", "client"),
		refreshTokenKey("https://issuer.example", "https://k8s.example", "other-client"),
	} {
		if key == different {
			t.Fatal("refresh-token key did not change when issuer, resource, or client ID changed")
		}
	}
}

func TestGetTokenStoresOnlyRefreshTokenInKeyringAfterBrowserLogin(t *testing.T) {
	server := newOAuthTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse token form: %v", err)
		}
		if r.Form.Get("grant_type") != "authorization_code" {
			t.Errorf("grant_type = %q", r.Form.Get("grant_type"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"memory-only-access","refresh_token":"keyring-refresh","token_type":"Bearer","expires_in":900}`)
	})
	callbackReservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	callbackURL := "http://" + callbackReservation.Addr().String() + "/callback"
	_ = callbackReservation.Close()
	store := &memoryKeyring{}
	client := Client{
		Resource: server.URL + "/resource", CacheDir: t.TempDir(), HTTPClient: server.Client(),
		Interactive: true, CallbackURL: callbackURL, Keyring: store, Stderr: io.Discard,
	}
	client.OpenBrowser = func(target string) error {
		authURL, err := url.Parse(target)
		if err != nil {
			return err
		}
		callback, err := url.Parse(authURL.Query().Get("redirect_uri"))
		if err != nil {
			return err
		}
		query := callback.Query()
		query.Set("state", authURL.Query().Get("state"))
		query.Set("code", "authorization-code")
		callback.RawQuery = query.Encode()
		response, err := http.Get(callback.String())
		if err != nil {
			return err
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return errors.New("OAuth callback rejected")
		}
		return nil
	}

	token, err := client.GetToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if token.AccessToken != "memory-only-access" || token.Expiry.IsZero() {
		t.Fatalf("ExecCredential token = %#v", token)
	}
	state, err := client.loadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.ClientID != "public-client" || state.Issuer != server.URL {
		t.Fatalf("metadata cache = %#v", state)
	}
	refresh, err := store.Get(keyringService, refreshTokenKey(server.URL, client.Resource, state.ClientID))
	if err != nil || refresh != "keyring-refresh" {
		t.Fatalf("keyring refresh token = %q, error = %v", refresh, err)
	}
	data, err := os.ReadFile(client.statePath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "memory-only-access") || strings.Contains(string(data), "keyring-refresh") ||
		strings.Contains(string(data), "access_token") || strings.Contains(string(data), "refresh_token") {
		t.Fatalf("OAuth token was persisted in cache: %s", data)
	}
}

func TestGetTokenDeletesInvalidGrantAndRequiresInteractiveLogin(t *testing.T) {
	var grant string
	server := newOAuthTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		grant = r.Form.Get("grant_type")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
	})
	client := Client{Resource: server.URL + "/resource", CacheDir: t.TempDir(), HTTPClient: server.Client(), Interactive: false, Keyring: &memoryKeyring{}}
	if err := client.saveState(cacheState{Version: cacheVersion, Resource: client.Resource, Issuer: server.URL, ClientID: "public-client"}); err != nil {
		t.Fatal(err)
	}
	store := &memoryKeyring{}
	client.Keyring = store
	account := refreshTokenKey(server.URL, client.Resource, "public-client")
	if err := store.Set(keyringService, account, "revoked-refresh"); err != nil {
		t.Fatal(err)
	}
	_, err := client.GetToken(t.Context())
	if err == nil || !strings.Contains(err.Error(), "interactive login is required") {
		t.Fatalf("GetToken error = %v, want interactive login required", err)
	}
	if grant != "refresh_token" {
		t.Fatalf("grant type = %q", grant)
	}
	if _, err := store.Get(keyringService, account); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("revoked refresh token remains in keyring: %v", err)
	}
}

func TestGetTokenStartsBrowserLoginAfterInvalidGrant(t *testing.T) {
	var grants []string
	server := newOAuthTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		grant := r.Form.Get("grant_type")
		grants = append(grants, grant)
		w.Header().Set("Content-Type", "application/json")
		if grant == "refresh_token" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		}
		_, _ = io.WriteString(w, `{"access_token":"new-access","refresh_token":"new-refresh","token_type":"Bearer","expires_in":900}`)
	})
	callbackReservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	callbackURL := "http://" + callbackReservation.Addr().String() + "/callback"
	_ = callbackReservation.Close()
	store := &memoryKeyring{}
	client := Client{
		Resource: server.URL + "/resource", CacheDir: t.TempDir(), HTTPClient: server.Client(),
		Interactive: true, CallbackURL: callbackURL, Keyring: store, Stderr: io.Discard,
	}
	if err := client.saveState(cacheState{Version: cacheVersion, Resource: client.Resource, Issuer: server.URL, ClientID: "public-client"}); err != nil {
		t.Fatal(err)
	}
	account := refreshTokenKey(server.URL, client.Resource, "public-client")
	if err := store.Set(keyringService, account, "revoked-refresh"); err != nil {
		t.Fatal(err)
	}
	client.OpenBrowser = func(target string) error {
		authURL, err := url.Parse(target)
		if err != nil {
			return err
		}
		callback, err := url.Parse(authURL.Query().Get("redirect_uri"))
		if err != nil {
			return err
		}
		query := callback.Query()
		query.Set("state", authURL.Query().Get("state"))
		query.Set("code", "fresh-authorization-code")
		callback.RawQuery = query.Encode()
		response, err := http.Get(callback.String())
		if err != nil {
			return err
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return errors.New("OAuth callback rejected")
		}
		return nil
	}

	token, err := client.GetToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if token.AccessToken != "new-access" {
		t.Fatalf("access token = %q", token.AccessToken)
	}
	if !slices.Equal(grants, []string{"refresh_token", "authorization_code"}) {
		t.Fatalf("OAuth grants = %v", grants)
	}
	if refresh, err := store.Get(keyringService, account); err != nil || refresh != "new-refresh" {
		t.Fatalf("replacement refresh token = %q, error = %v", refresh, err)
	}
}

func TestGetTokenFailsClosedWhenKeyringIsUnavailable(t *testing.T) {
	server := newOAuthTestServer(t, nil)
	store := &memoryKeyring{getErr: errors.New("keyring unavailable")}
	client := Client{
		Resource: server.URL + "/resource", CacheDir: t.TempDir(), HTTPClient: server.Client(),
		Interactive: true, Keyring: store,
	}
	if err := client.saveState(cacheState{Version: cacheVersion, Resource: client.Resource, Issuer: server.URL, ClientID: "public-client"}); err != nil {
		t.Fatal(err)
	}
	browserOpened := false
	client.OpenBrowser = func(string) error { browserOpened = true; return nil }
	_, err := client.GetToken(t.Context())
	if err == nil || !strings.Contains(err.Error(), "read OAuth credential from OS keyring") {
		t.Fatalf("GetToken error = %v, want keyring failure", err)
	}
	if browserOpened {
		t.Fatal("browser login started after keyring access failed")
	}
}

func TestRefreshErrorDoesNotExposeOAuthResponseBody(t *testing.T) {
	server := newOAuthTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"error":"server_error","error_description":"sensitive-refresh-secret"}`)
	})
	store := &memoryKeyring{}
	client := Client{Resource: server.URL + "/resource", CacheDir: t.TempDir(), HTTPClient: server.Client(), Keyring: store}
	if err := client.saveState(cacheState{Version: cacheVersion, Resource: client.Resource, Issuer: server.URL, ClientID: "public-client"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(keyringService, refreshTokenKey(server.URL, client.Resource, "public-client"), "sensitive-refresh-secret"); err != nil {
		t.Fatal(err)
	}
	_, err := client.GetToken(t.Context())
	if err == nil {
		t.Fatal("GetToken unexpectedly succeeded")
	}
	if strings.Contains(err.Error(), "sensitive-refresh-secret") {
		t.Fatalf("OAuth error exposed response body: %v", err)
	}
}
