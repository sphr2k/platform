// Package githubapp isolates GitHub App authentication and installation token
// issuance from Forge's authorization and HTTP domain.
package githubapp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/bradleyfalzon/ghinstallation/v2"
	"github.com/google/go-github/v75/github"
	"github.com/sphr2k/forge/internal/forge/domain"
)

type IssuedToken struct {
	Value       string               `json:"token"`
	TokenType   string               `json:"token_type"`
	ExpiresAt   time.Time            `json:"expires_at"`
	Scope       domain.Scope         `json:"scope"`
	Permissions domain.PermissionSet `json:"permissions"`
}
type Issuer interface {
	Issue(context.Context, domain.TokenRequest) (IssuedToken, error)
}
type Client struct {
	expectedInstallationID int64
	api                    *github.Client
	transport              http.RoundTripper
}

func NewFromEnvironment() (*Client, error) {
	idText := os.Getenv("GITHUB_APP_ID")
	key := []byte(os.Getenv("GITHUB_APP_PRIVATE_KEY"))
	encoded := os.Getenv("GITHUB_APP_PRIVATE_KEY_B64")
	if encoded != "" {
		if len(key) > 0 {
			return nil, errors.New("conflicting GitHub App private key formats")
		}
		var err error
		key, err = base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, errors.New("invalid GitHub App key encoding")
		}
	}
	if idText == "" || len(key) == 0 {
		return nil, errors.New("GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY_B64 required")
	}
	appID, err := strconv.ParseInt(idText, 10, 64)
	if err != nil || appID <= 0 {
		return nil, errors.New("invalid GITHUB_APP_ID")
	}
	var expectedID int64
	if text := os.Getenv("GITHUB_APP_INSTALLATION_ID"); text != "" {
		expectedID, err = strconv.ParseInt(text, 10, 64)
		if err != nil || expectedID <= 0 {
			return nil, errors.New("invalid GITHUB_APP_INSTALLATION_ID")
		}
	}
	tr, err := ghinstallation.NewAppsTransport(http.DefaultTransport, appID, key)
	if err != nil {
		return nil, errors.New("invalid GitHub App signing key")
	}
	return &Client{
		expectedInstallationID: expectedID,
		api:                    github.NewClient(&http.Client{Transport: tr, Timeout: 15 * time.Second}),
		transport:              http.DefaultTransport,
	}, nil
}

// NewClient accepts a preconfigured GitHub App JWT-authenticated API client
// and transport. Tests may supply a fake HTTP server without real credentials.
func NewClient(api *github.Client, transport http.RoundTripper) *Client {
	return &Client{api: api, transport: transport}
}
func (c *Client) Issue(ctx context.Context, req domain.TokenRequest) (IssuedToken, error) {
	if err := domain.ValidateRequest(req); err != nil {
		return IssuedToken{}, err
	}
	owner := req.Scope.Owner
	var inst *github.Installation
	var err error
	if req.Scope.Repositories.Selection == "all" {
		inst, _, err = c.api.Apps.FindUserInstallation(ctx, owner)
		if err != nil {
			if isHTTP(err, http.StatusNotFound) {
				inst, _, err = c.api.Apps.FindOrganizationInstallation(ctx, owner)
			}
		}
	} else {
		for _, repo := range req.Scope.Repositories.Names {
			found, _, e := c.api.Apps.FindRepositoryInstallation(ctx, owner, repo)
			if e != nil {
				return IssuedToken{}, fmt.Errorf("repository installation: %w", e)
			}
			if found == nil || found.GetID() <= 0 || found.GetAccount() == nil ||
				!strings.EqualFold(found.GetAccount().GetLogin(), owner) {
				return IssuedToken{}, errors.New("repository has unexpected installation owner")
			}
			if inst != nil && found.GetID() != inst.GetID() {
				return IssuedToken{}, errors.New("repositories belong to different installations")
			}
			inst = found
		}
	}
	if err != nil {
		return IssuedToken{}, fmt.Errorf("installation lookup: %w", err)
	}
	if inst == nil || inst.GetID() <= 0 || inst.GetAccount() == nil ||
		!strings.EqualFold(inst.GetAccount().GetLogin(), owner) || inst.SuspendedAt != nil {
		return IssuedToken{}, errors.New("missing, suspended or unexpected installation")
	}
	if c.expectedInstallationID != 0 && inst.GetID() != c.expectedInstallationID {
		return IssuedToken{}, errors.New("unexpected GitHub App installation")
	}
	if req.Scope.Repositories.Selection == "all" && inst.GetRepositorySelection() != "all" {
		// "all" denotes all repositories of this installation; even selected
		// installations have an "all installed repos" token scope. Explicitly
		// reject here to avoid accidentally confusing account-wide with selected.
		return IssuedToken{}, errors.New("installation is not configured for all repositories")
	}
	perms, err := encodePermissions(req.Permissions)
	if err != nil {
		return IssuedToken{}, err
	}
	opts := &github.InstallationTokenOptions{Permissions: perms}
	if req.Scope.Repositories.Selection == "selected" {
		opts.Repositories = append([]string(nil), req.Scope.Repositories.Names...)
	}
	tok, _, err := c.api.Apps.CreateInstallationToken(ctx, inst.GetID(), opts)
	if err != nil {
		return IssuedToken{}, fmt.Errorf("installation token mint: %w", err)
	}
	if tok == nil || tok.GetToken() == "" {
		return IssuedToken{}, errors.New("GitHub did not return a token")
	}
	mismatch := func(detail string) (IssuedToken, error) {
		// GitHub may have minted an unexpected token. Never return it to the caller.
		revokeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = c.Revoke(revokeCtx, tok.GetToken())
		return IssuedToken{}, fmt.Errorf("GitHub response mismatch: %s", detail)
	}
	issued, err := decodePermissions(tok.Permissions)
	if err != nil {
		return mismatch("invalid reported permissions")
	}
	if !samePermissions(req.Permissions, issued) {
		return mismatch("permissions")
	}
	if req.Scope.Repositories.Selection == "selected" {
		if len(tok.Repositories) != len(req.Scope.Repositories.Names) {
			return mismatch("repository count")
		}
		requested := map[string]bool{}
		for _, name := range req.Scope.Repositories.Names {
			requested[strings.ToLower(name)] = true
		}
		for _, repo := range tok.Repositories {
			if repo == nil || repo.Owner == nil || !strings.EqualFold(repo.Owner.GetLogin(), owner) ||
				!requested[strings.ToLower(repo.GetName())] || !strings.EqualFold(repo.GetFullName(), owner+"/"+repo.GetName()) {
				return mismatch("repository scope")
			}
			delete(requested, strings.ToLower(repo.GetName()))
		}
		if len(requested) != 0 {
			return mismatch("missing repository")
		}
	}
	expires := tok.GetExpiresAt().Time
	if expires.IsZero() || !expires.After(time.Now()) {
		return mismatch("expiry")
	}
	return IssuedToken{Value: tok.GetToken(), TokenType: "Bearer", ExpiresAt: expires, Scope: req.Scope, Permissions: issued}, nil
}
func encodePermissions(p domain.PermissionSet) (*github.InstallationPermissions, error) {
	merged := map[string]string{}
	for k, v := range p.Repository {
		merged[k] = v
	}
	for k, v := range p.Organization {
		if _, duplicate := merged[k]; duplicate {
			return nil, errors.New("ambiguous permission domain")
		}
		merged[k] = v
	}
	raw, err := json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	var out github.InstallationPermissions
	// The domain catalog validates classification; this verifies go-github
	// can encode every requested permission, preventing silent omission.
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	roundtrip := map[string]string{}
	if err := json.Unmarshal(encoded, &roundtrip); err != nil {
		return nil, err
	}
	if len(roundtrip) != len(merged) {
		return nil, errors.New("permission absent from go-github API model")
	}
	for key, val := range merged {
		if roundtrip[key] != val {
			return nil, fmt.Errorf("permission %q cannot be serialized", key)
		}
	}
	return &out, nil
}
func decodePermissions(p *github.InstallationPermissions) (domain.PermissionSet, error) {
	if p == nil {
		return domain.PermissionSet{}, errors.New("no permissions in GitHub token")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return domain.PermissionSet{}, err
	}
	rawMap := map[string]string{}
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		return domain.PermissionSet{}, err
	}
	out := domain.PermissionSet{Repository: map[string]string{}, Organization: map[string]string{}}
	for key, level := range rawMap {
		if key == "metadata" && level == "read" {
			out.Repository[key] = level
			continue
		}
		if err := domain.ValidatePermissions(domain.PermissionSet{Repository: map[string]string{key: level}}); err == nil {
			out.Repository[key] = level
		} else if err := domain.ValidatePermissions(domain.PermissionSet{Organization: map[string]string{key: level}}); err == nil {
			out.Organization[key] = level
		} else {
			return domain.PermissionSet{}, fmt.Errorf("unsupported reported permission %q", key)
		}
	}
	return out, nil
}
func samePermissions(want, got domain.PermissionSet) bool {
	for k, v := range want.Repository {
		if got.Repository[k] != v {
			return false
		}
	}
	for k, v := range want.Organization {
		if got.Organization[k] != v {
			return false
		}
	}
	for k, v := range got.Repository {
		if k == "metadata" && v == "read" {
			continue
		}
		if want.Repository[k] != v {
			return false
		}
	}
	for k, v := range got.Organization {
		if want.Organization[k] != v {
			return false
		}
	}
	return true
}
func isHTTP(err error, code int) bool {
	var e *github.ErrorResponse
	return errors.As(err, &e) && e.Response != nil && e.Response.StatusCode == code
}

type bearerTransport struct {
	parent http.RoundTripper
	token  string
}

func (t bearerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	copyReq := request.Clone(request.Context())
	copyReq.Header.Set("Authorization", "Bearer "+t.token)
	return t.parent.RoundTrip(copyReq)
}
func (c *Client) Revoke(ctx context.Context, token string) error {
	if token == "" {
		return errors.New("empty token")
	}
	parent := c.transport
	if parent == nil {
		parent = http.DefaultTransport
	}
	// Revoke only this newly issued token; do not use a cached installation transport.
	api := github.NewClient(&http.Client{Transport: bearerTransport{parent: parent, token: token}, Timeout: 3 * time.Second})
	// Test clients can redirect revocation to their private fixture endpoint.
	api.BaseURL = c.api.BaseURL
	_, err := api.Apps.RevokeInstallationToken(ctx)
	return err
}

var _ Issuer = (*Client)(nil)
