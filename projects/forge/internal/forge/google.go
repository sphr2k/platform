package forge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

const (
	googleIssuer    = "https://accounts.google.com"
	googleGroupsURL = "https://admin.googleapis.com/admin/directory/v1/groups/"
	// googleLookupTimeout bounds one membership request, so a slow answer rejects the login
	// well within the exchange deadline.
	googleLookupTimeout = 5 * time.Second
	// googleMemberTTL is how long Forge trusts a positive answer before it asks Google again.
	googleMemberTTL = 2 * time.Minute
)

// GoogleConfig opts an issuer into Google logins with a Workspace group check. The caller sends the
// ID token and the access token of one login; Forge asks Google with that access token whether the
// person is a member of Group and passes the answer to conditions as claims.groups.
type GoogleConfig struct {
	HostedDomain string `yaml:"hostedDomain"`
	Group        string `yaml:"group"`
}

const domainPattern = `[a-z0-9-]+(\.[a-z0-9-]+)+$`

var (
	hostedDomain = regexp.MustCompile(`^` + domainPattern)
	groupAddress = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*@` + domainPattern)
)

func (g *GoogleConfig) validate(c IssuerConfig) error {
	if g == nil {
		return nil
	}
	if c.Issuer != googleIssuer || c.JWKSURI != "" || !hostedDomain.MatchString(g.HostedDomain) || !groupAddress.MatchString(g.Group) {
		return fmt.Errorf("issuer %q: google requires issuer %s with discovery, a hostedDomain and a group address", c.ID, googleIssuer)
	}
	return nil
}

// sharesAudience reports whether two issuer entries may accept the same issuer and audience. Google
// logins use one OAuth client for every usage, but only if all its entries make the same group check.
func (c IssuerConfig) sharesAudience(other IssuerConfig) bool {
	if c.Google != nil && other.Google != nil {
		return *c.Google == *other.Google
	}
	return c.Google == nil && other.Google == nil && strings.Join(c.Usages, ",") == strings.Join(other.Usages, ",")
}

// errNotGoogle means that no Google issuer accepts the ID token for the requested usage.
var errNotGoogle = errors.New("OIDC JWT not valid for a Google issuer")

// verifyGoogle verifies the ID and access token of one Google login and resolves the group.
func (a *Auth) verifyGoogle(ctx context.Context, idRaw, accessRaw, usage string) (*VerifiedIdentity, error) {
	for _, i := range a.issuers {
		if i.config.Google == nil || !i.config.allows(usage) {
			continue
		}
		id, err := i.verifier.Verify(ctx, idRaw)
		if err != nil {
			continue
		}
		return a.google.identity(ctx, i.config, id, accessRaw)
	}
	return nil, errNotGoogle
}

// VerifyOCI verifies registry credentials. Only Google logins carry an access token here; other
// registry issuers do not accept pairs.
func (a *Auth) VerifyOCI(ctx context.Context, idRaw, accessRaw string) (*VerifiedIdentity, error) {
	if accessRaw == "" {
		return a.VerifyFor(ctx, idRaw, "oci")
	}
	return a.verifyGoogle(ctx, idRaw, accessRaw, "oci")
}

type googleMembership struct{ group, subject string }

// googleGroups asks the Admin SDK for group memberships and remembers positive answers briefly.
// It never keeps a token.
type googleGroups struct {
	client  *http.Client
	mu      sync.Mutex
	members map[googleMembership]time.Time
}

func newGoogleGroups() *googleGroups {
	return &googleGroups{
		client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		members: map[googleMembership]time.Time{},
	}
}

func (g *googleGroups) identity(ctx context.Context, issuer IssuerConfig, id *oidc.IDToken, access string) (*VerifiedIdentity, error) {
	claims := map[string]any{}
	if err := id.Claims(&claims); err != nil {
		return nil, errors.New("invalid claims")
	}
	// azp names the client that requested the token. It differs from the audience when another
	// client of the same Google Cloud project asked for it.
	if azp, ok := claims["azp"]; len(id.Audience) != 1 || ok && azp != id.Audience[0] {
		return nil, errors.New("google ID token was issued to another client")
	}
	// Google documents email_verified as a boolean and shows it as a string.
	if verified := claims["email_verified"]; verified != true && verified != "true" {
		return nil, errors.New("google account has no verified email")
	}
	if claims["hd"] != issuer.Google.HostedDomain || !numericID.MatchString(id.Subject) {
		return nil, errors.New("google account is outside the hosted domain")
	}
	// Google always includes at_hash when it issues both tokens for an authorization code. Without
	// it nothing signed ties the access token to this person and client.
	if err := id.VerifyAccessToken(access); err != nil {
		return nil, errors.New("google access token does not belong to the ID token")
	}
	member, err := g.member(ctx, googleMembership{issuer.Google.Group, id.Subject}, access)
	if err != nil {
		slog.WarnContext(ctx, "Google group lookup failed", "issuer", issuer.ID, "error", err)
		return nil, err
	}
	groups := []string{}
	if member {
		groups = append(groups, issuer.Google.Group)
	}
	claims["groups"] = groups // Only Google's answer counts, whatever the token claims.
	return &VerifiedIdentity{Expires: id.Expiry, IssuerID: issuer.ID, Claims: claims}, nil
}

// member returns Google's answer. Its errors are safe to log: they carry neither the access token
// nor the response body.
func (g *googleGroups) member(ctx context.Context, key googleMembership, access string) (bool, error) {
	asked := time.Now()
	g.mu.Lock()
	until := g.members[key]
	g.mu.Unlock()
	if asked.Before(until) {
		return true, nil
	}
	ctx, cancel := context.WithTimeout(ctx, googleLookupTimeout)
	defer cancel()
	target := googleGroupsURL + url.PathEscape(key.group) + "/hasMember/" + url.PathEscape(key.subject)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return false, errors.New("invalid membership request")
	}
	req.Header.Set("Authorization", "Bearer "+access)
	resp, err := g.client.Do(req)
	if err != nil {
		return false, errors.New("membership request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("membership request returned HTTP %d", resp.StatusCode)
	}
	var answer struct {
		IsMember *bool `json:"isMember"`
	}
	body := json.NewDecoder(io.LimitReader(resp.Body, 4096))
	if body.Decode(&answer) != nil || body.Decode(new(any)) != io.EOF || answer.IsMember == nil {
		return false, errors.New("membership response is malformed")
	}
	if *answer.IsMember {
		g.mu.Lock()
		g.members[key] = asked.Add(googleMemberTTL)
		g.mu.Unlock()
	}
	return *answer.IsMember, nil
}
