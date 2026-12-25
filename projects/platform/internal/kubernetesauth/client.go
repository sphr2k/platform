package kubernetesauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"github.com/zalando/go-keyring"
	"golang.org/x/oauth2"
)

const (
	defaultCallbackURL = "http://127.0.0.1:8400/callback"
	keyringService     = "homelabctl"
	cacheVersion       = 2
)

type Client struct {
	Resource    string
	Interactive bool
	CallbackURL string
	CacheDir    string
	HTTPClient  *http.Client
	Keyring     keyring.Keyring
	Stderr      io.Writer
	OpenBrowser func(string) error
}

type systemKeyring struct{}

func (systemKeyring) Set(service, user, password string) error {
	return keyring.Set(service, user, password)
}

func (systemKeyring) Get(service, user string) (string, error) {
	return keyring.Get(service, user)
}

func (systemKeyring) Delete(service, user string) error {
	return keyring.Delete(service, user)
}

func (systemKeyring) DeleteAll(service string) error {
	return keyring.DeleteAll(service)
}

func (systemKeyring) ListUsers(service string) ([]string, error) {
	return keyring.ListUsers(service)
}

type Token struct {
	AccessToken string
	Expiry      time.Time
}

type cacheState struct {
	Version  int    `json:"version"`
	Resource string `json:"resource"`
	Issuer   string `json:"issuer,omitempty"`
	ClientID string `json:"client_id"`
}

type discoveredOAuth struct {
	protected *oauthex.ProtectedResourceMetadata
	server    *oauthex.AuthServerMeta
	scopes    []string
}

type sanitizedOAuthError struct {
	operation string
	status    int
	err       error
}

func (e sanitizedOAuthError) Error() string {
	if e.status != 0 {
		return fmt.Sprintf("%s: OAuth server returned HTTP %d", e.operation, e.status)
	}
	return e.operation + ": OAuth request failed"
}

func (e sanitizedOAuthError) Unwrap() error { return e.err }

func sanitizeOAuthError(operation string, err error) error {
	var retrieveErr *oauth2.RetrieveError
	if errors.As(err, &retrieveErr) {
		status := 0
		if retrieveErr.Response != nil {
			status = retrieveErr.Response.StatusCode
		}
		return sanitizedOAuthError{operation: operation, status: status, err: err}
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func (c Client) GetToken(ctx context.Context) (Token, error) {
	if c.Resource == "" {
		return Token{}, errors.New("protected resource is required")
	}
	resourceURL, err := url.Parse(c.Resource)
	if err != nil || resourceURL.Scheme == "" || resourceURL.Host == "" {
		return Token{}, errors.New("protected resource must be an absolute URL")
	}
	if c.CallbackURL == "" {
		c.CallbackURL = defaultCallbackURL
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 20 * time.Second}
	}
	if c.Keyring == nil {
		c.Keyring = systemKeyring{}
	}
	if c.Stderr == nil {
		c.Stderr = io.Discard
	}
	if c.OpenBrowser == nil {
		c.OpenBrowser = openBrowser
	}
	if c.CacheDir == "" {
		cacheRoot, err := os.UserCacheDir()
		if err != nil {
			return Token{}, fmt.Errorf("resolve user cache directory: %w", err)
		}
		c.CacheDir = filepath.Join(cacheRoot, "homelabctl", "kubernetes-auth")
	}

	state, err := c.loadState()
	if err != nil {
		return Token{}, err
	}
	discovered, err := c.discover(ctx)
	if err != nil {
		return Token{}, err
	}
	if discovered.server.Issuer == "" {
		return Token{}, errors.New("authorization server metadata contains no issuer")
	}
	state.Issuer = discovered.server.Issuer

	if state.ClientID != "" {
		account := refreshTokenKey(state.Issuer, c.Resource, state.ClientID)
		refreshToken, keyringErr := c.Keyring.Get(keyringService, account)
		if keyringErr == nil && refreshToken != "" {
			token, rotatedToken, refreshErr := c.refresh(ctx, discovered, state, refreshToken)
			if refreshErr == nil {
				if rotatedToken == "" {
					rotatedToken = refreshToken
				}
				if err := c.Keyring.Set(keyringService, account, rotatedToken); err != nil {
					return Token{}, fmt.Errorf("store refreshed OAuth credential in OS keyring: %w", err)
				}
				if err := c.saveState(state); err != nil {
					return Token{}, err
				}
				return token, nil
			}
			if !isInvalidGrant(refreshErr) {
				return Token{}, refreshErr
			}
			if err := c.Keyring.Delete(keyringService, account); err != nil && !errors.Is(err, keyring.ErrNotFound) {
				return Token{}, fmt.Errorf("delete rejected OAuth credential from OS keyring: %w", err)
			}
			if !c.Interactive {
				return Token{}, errors.New("OAuth refresh credential was rejected; interactive login is required")
			}
			_, _ = fmt.Fprintln(c.Stderr, "OAuth refresh credential was rejected; interactive login is required.")
		} else if keyringErr != nil && !errors.Is(keyringErr, keyring.ErrNotFound) {
			return Token{}, fmt.Errorf("read OAuth credential from OS keyring: %w", keyringErr)
		}
	}

	if !c.Interactive {
		return Token{}, errors.New("interactive OAuth login required because no refresh token is available in the OS keyring")
	}

	if state.ClientID == "" {
		clientID, err := c.register(ctx, discovered)
		if err != nil {
			return Token{}, err
		}
		state = cacheState{Version: cacheVersion, Resource: c.Resource, Issuer: discovered.server.Issuer, ClientID: clientID}
		if err := c.saveState(state); err != nil {
			return Token{}, err
		}
	}

	token, refreshToken, err := c.login(ctx, discovered, state)
	if err != nil {
		return Token{}, err
	}
	if refreshToken == "" {
		return Token{}, errors.New("OAuth login returned no refresh token; offline access is required")
	}
	account := refreshTokenKey(state.Issuer, c.Resource, state.ClientID)
	if err := c.Keyring.Set(keyringService, account, refreshToken); err != nil {
		return Token{}, fmt.Errorf("store OAuth refresh credential in OS keyring: %w", err)
	}
	if err := c.saveState(state); err != nil {
		return Token{}, err
	}
	return token, nil
}

func refreshTokenKey(issuer, resource, clientID string) string {
	sum := sha256.Sum256([]byte(issuer + "\x00" + resource + "\x00" + clientID))
	return "kubernetes-oauth-" + hex.EncodeToString(sum[:])
}

func isInvalidGrant(err error) bool {
	var retrieveErr *oauth2.RetrieveError
	return errors.As(err, &retrieveErr) && retrieveErr.ErrorCode == "invalid_grant"
}

func (c Client) discover(ctx context.Context) (*discoveredOAuth, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Resource, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("discover protected resource: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	challenges, err := oauthex.ParseWWWAuthenticate(resp.Header.Values("WWW-Authenticate"))
	if err != nil {
		return nil, fmt.Errorf("parse OAuth challenge: %w", err)
	}
	metadataURL := ""
	for _, challenge := range challenges {
		if challenge.Scheme == "bearer" {
			if value := challenge.Params["resource_metadata"]; value != "" {
				metadataURL = value
				break
			}
		}
	}
	if metadataURL == "" {
		return nil, errors.New("Cloudflare Access response did not advertise RFC 9728 resource_metadata")
	}

	protected, err := oauthex.GetProtectedResourceMetadata(ctx, metadataURL, c.Resource, c.HTTPClient)
	if err != nil {
		return nil, fmt.Errorf("discover protected resource metadata: %w", err)
	}
	if len(protected.AuthorizationServers) == 0 {
		return nil, errors.New("protected resource metadata contains no authorization server")
	}
	server, err := mcpauth.GetAuthServerMetadata(ctx, protected.AuthorizationServers[0], c.HTTPClient)
	if err != nil {
		return nil, fmt.Errorf("discover authorization server metadata: %w", err)
	}
	if server == nil {
		return nil, errors.New("authorization server metadata was not found")
	}
	if server.RegistrationEndpoint == "" {
		return nil, errors.New("authorization server does not advertise dynamic client registration")
	}
	if !slices.Contains(server.CodeChallengeMethodsSupported, "S256") {
		return nil, errors.New("authorization server does not advertise PKCE S256")
	}
	return &discoveredOAuth{
		protected: protected,
		server:    server,
		scopes:    desiredScopes(server.ScopesSupported),
	}, nil
}

func desiredScopes(supported []string) []string {
	if len(supported) == 0 {
		return nil
	}
	preferred := []string{"openid", "email", "profile", "groups", "offline_access"}
	var scopes []string
	for _, scope := range preferred {
		if slices.Contains(supported, scope) {
			scopes = append(scopes, scope)
		}
	}
	return scopes
}

func (c Client) register(ctx context.Context, discovered *discoveredOAuth) (string, error) {
	registration, err := oauthex.RegisterClient(ctx, discovered.server.RegistrationEndpoint, &oauthex.ClientRegistrationMetadata{
		RedirectURIs:            []string{c.CallbackURL},
		TokenEndpointAuthMethod: "none",
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		ClientName:              "homelabctl",
		Scope:                   strings.Join(discovered.scopes, " "),
	}, c.HTTPClient)
	if err != nil {
		return "", fmt.Errorf("register OAuth client: %w", err)
	}
	if registration.ClientID == "" {
		return "", errors.New("OAuth client registration returned no client_id")
	}
	return registration.ClientID, nil
}

func (c Client) oauthConfig(discovered *discoveredOAuth, clientID string) *oauth2.Config {
	return &oauth2.Config{
		ClientID: clientID,
		Endpoint: oauth2.Endpoint{
			AuthURL:   discovered.server.AuthorizationEndpoint,
			TokenURL:  discovered.server.TokenEndpoint,
			AuthStyle: oauth2.AuthStyleInParams,
		},
		RedirectURL: c.CallbackURL,
		Scopes:      discovered.scopes,
	}
}

func (c Client) login(ctx context.Context, discovered *discoveredOAuth, state cacheState) (Token, string, error) {
	callback, err := url.Parse(c.CallbackURL)
	if err != nil {
		return Token{}, "", fmt.Errorf("parse callback URL: %w", err)
	}
	listener, err := net.Listen("tcp", callback.Host)
	if err != nil {
		return Token{}, "", fmt.Errorf("listen for OAuth callback on %s: %w", callback.Host, err)
	}
	defer listener.Close()

	stateValue, err := randomURLString(32)
	if err != nil {
		return Token{}, "", err
	}
	verifier := oauth2.GenerateVerifier()
	config := c.oauthConfig(discovered, state.ClientID)
	authURL := config.AuthCodeURL(
		stateValue,
		oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("resource", discovered.protected.Resource),
	)

	type callbackResult struct {
		code string
		err  error
	}
	result := make(chan callbackResult, 1)
	mux := http.NewServeMux()
	mux.HandleFunc(callback.Path, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("state") != stateValue {
			http.Error(w, "invalid OAuth state", http.StatusBadRequest)
			select {
			case result <- callbackResult{err: errors.New("OAuth callback state mismatch")}:
			default:
			}
			return
		}
		if oauthErr := r.URL.Query().Get("error"); oauthErr != "" {
			description := r.URL.Query().Get("error_description")
			http.Error(w, "OAuth authorization failed", http.StatusUnauthorized)
			select {
			case result <- callbackResult{err: fmt.Errorf("OAuth authorization failed: %s: %s", oauthErr, description)}:
			default:
			}
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "missing authorization code", http.StatusBadRequest)
			select {
			case result <- callbackResult{err: errors.New("OAuth callback contained no authorization code")}:
			default:
			}
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<h1>Authenticated</h1><p>You can close this tab.</p>")
		select {
		case result <- callbackResult{code: code}:
		default:
		}
	})

	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = server.Serve(listener)
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	_, _ = fmt.Fprintln(c.Stderr, "Opening browser for Cloudflare Access authentication...")
	if err := c.OpenBrowser(authURL); err != nil {
		_, _ = fmt.Fprintf(c.Stderr, "Open this URL in a browser:\n%s\n", authURL)
	}

	var callbackResultValue callbackResult
	select {
	case <-ctx.Done():
		return Token{}, "", ctx.Err()
	case callbackResultValue = <-result:
	}
	if callbackResultValue.err != nil {
		return Token{}, "", callbackResultValue.err
	}

	oauthContext := context.WithValue(ctx, oauth2.HTTPClient, c.HTTPClient)
	token, err := config.Exchange(
		oauthContext,
		callbackResultValue.code,
		oauth2.VerifierOption(verifier),
		oauth2.SetAuthURLParam("resource", discovered.protected.Resource),
	)
	if err != nil {
		return Token{}, "", sanitizeOAuthError("exchange OAuth authorization code", err)
	}
	return c.applyToken(token)
}

func (c Client) refresh(ctx context.Context, discovered *discoveredOAuth, state cacheState, refreshToken string) (Token, string, error) {
	config := c.oauthConfig(discovered, state.ClientID)
	existing := &oauth2.Token{
		RefreshToken: refreshToken,
	}
	oauthContext := context.WithValue(ctx, oauth2.HTTPClient, c.HTTPClient)
	refreshed, err := config.TokenSource(oauthContext, existing).Token()
	if err != nil {
		return Token{}, "", sanitizeOAuthError("refresh OAuth access token", err)
	}
	return c.applyToken(refreshed)
}

func (c Client) applyToken(token *oauth2.Token) (Token, string, error) {
	if token == nil || token.AccessToken == "" || token.Expiry.IsZero() {
		return Token{}, "", errors.New("OAuth token response is missing access token or expiry")
	}
	return Token{AccessToken: token.AccessToken, Expiry: token.Expiry}, token.RefreshToken, nil
}

func (c Client) statePath() string {
	sum := sha256.Sum256([]byte(c.Resource))
	return filepath.Join(c.CacheDir, hex.EncodeToString(sum[:12])+".json")
}

func (c Client) loadState() (cacheState, error) {
	path := c.statePath()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return cacheState{Version: cacheVersion, Resource: c.Resource}, nil
	}
	if err != nil {
		return cacheState{}, fmt.Errorf("read OAuth cache: %w", err)
	}
	var state cacheState
	if err := json.Unmarshal(data, &state); err != nil {
		return cacheState{}, fmt.Errorf("decode OAuth cache: %w", err)
	}
	if state.Resource != c.Resource {
		state = cacheState{Version: cacheVersion, Resource: c.Resource}
		if err := c.saveState(state); err != nil {
			return cacheState{}, err
		}
		return state, nil
	}
	state.Version = cacheVersion
	if err := c.saveState(state); err != nil {
		return cacheState{}, err
	}
	return state, nil
}

func (c Client) saveState(state cacheState) error {
	if err := os.MkdirAll(c.CacheDir, 0o700); err != nil {
		return fmt.Errorf("create OAuth cache directory: %w", err)
	}
	if err := os.Chmod(c.CacheDir, 0o700); err != nil {
		return fmt.Errorf("protect OAuth cache directory: %w", err)
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	path := c.statePath()
	tmp, err := os.CreateTemp(c.CacheDir, ".oauth-*.tmp")
	if err != nil {
		return fmt.Errorf("create OAuth cache file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("protect OAuth cache file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write OAuth cache file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync OAuth cache file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace OAuth cache file: %w", err)
	}
	return nil
}

func randomURLString(size int) (string, error) {
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		return "", fmt.Errorf("generate random OAuth state: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

func openBrowser(target string) error {
	var command *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		command = exec.Command("open", target)
	case "windows":
		command = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	default:
		command = exec.Command("xdg-open", target)
	}
	if err := command.Start(); err != nil {
		return fmt.Errorf("open browser: %w", err)
	}
	return nil
}
