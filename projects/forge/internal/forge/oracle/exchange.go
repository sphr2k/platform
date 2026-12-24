// Package oracle exchanges GitHub Actions tokens for Oracle Cloud resource principal session tokens.
package oracle

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ttl is the lifetime of an issued token. Oracle takes rpst_exp in minutes, up to twelve hours.
const ttl = 20 * time.Minute

// Credential is a session token bound to the public key of the request.
type Credential struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Exchanger holds the OAuth client that the domain's identity propagation trust allows to exchange tokens.
type Exchanger struct {
	endpoint, clientID, clientSecret, resourceType string
	client                                         *http.Client
}

// New returns an exchanger for one identity domain.
func New(domain, clientID, clientSecret, resourceType string) *Exchanger {
	return &Exchanger{
		endpoint: domain + "/oauth2/v1/token", clientID: clientID, clientSecret: clientSecret, resourceType: resourceType,
		client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

// Exchange requests a session token. publicKey is a Base64 DER SubjectPublicKeyInfo. Errors carry no
// response text beyond Oracle's error code.
// https://docs.oracle.com/en-us/iaas/Content/Identity/api-getstarted/json_web_token_exchange.htm
func (e *Exchanger) Exchange(ctx context.Context, subjectToken, publicKey string) (Credential, error) {
	form := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"requested_token_type": {"urn:oci:token-type:oci-rpst"},
		"subject_token_type":   {"jwt"},
		"subject_token":        {subjectToken},
		"public_key":           {publicKey},
		"res_type":             {e.resourceType},
		"rpst_exp":             {strconv.Itoa(int(ttl / time.Minute))},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Credential{}, errors.New("invalid Oracle endpoint")
	}
	req.SetBasicAuth(e.clientID, e.clientSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := e.client.Do(req)
	if err != nil {
		return Credential{}, errors.New("oracle identity domain unreachable")
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		Token string `json:"token"`
		Error string `json:"error"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body)
	if resp.StatusCode != http.StatusOK {
		return Credential{}, fmt.Errorf("oracle identity domain returned %d %q", resp.StatusCode, body.Error)
	}
	claims, err := Claims(body.Token)
	if decodeErr != nil || err != nil {
		return Credential{}, errors.New("oracle identity domain returned no session token")
	}
	exp, _ := claims["exp"].(float64)
	expires := time.Unix(int64(exp), 0).UTC()
	if now := time.Now(); !expires.After(now) || expires.After(now.Add(ttl+time.Minute)) {
		return Credential{}, errors.New("oracle session token has an unexpected lifetime")
	}
	return Credential{Token: body.Token, ExpiresAt: expires}, nil
}

// Claims reads a JWT's claims without verifying its signature.
func Claims(raw string) (map[string]any, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid JWT")
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid JWT")
	}
	claims := map[string]any{}
	if err := json.Unmarshal(data, &claims); err != nil {
		return nil, errors.New("invalid JWT")
	}
	return claims, nil
}
