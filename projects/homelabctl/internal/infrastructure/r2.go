package infrastructure

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strings"
	"time"

	"github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/accounts"
	"github.com/cloudflare/cloudflare-go/v7/option"
)

const stateCredentialCleanupMargin = 5 * time.Minute

// MintStateCredentials uses Cloudflare's documented local-signing flow. The
// parent SK exists only transiently in memory; Pulumi receives temporary values.
func MintStateCredentials(ctx context.Context, c Config, parent StateCredentials) (StateCredentials, error) {
	return mintStateCredentials(ctx, c, parent)
}

func mintStateCredentials(ctx context.Context, c Config, parent StateCredentials, opts ...option.RequestOption) (StateCredentials, error) {
	if parent.Passphrase == "" || parent.APIToken == "" {
		return StateCredentials{}, fmt.Errorf("R2 API token and state passphrase are required")
	}
	backend, err := url.Parse(c.BackendURL)
	if err != nil {
		return StateCredentials{}, fmt.Errorf("invalid R2 backend URL")
	}
	endpoint, err := url.Parse(backend.Query().Get("endpoint"))
	if err != nil {
		return StateCredentials{}, fmt.Errorf("invalid R2 endpoint")
	}
	accountID, ok := strings.CutSuffix(endpoint.Hostname(), ".r2.cloudflarestorage.com")
	if !ok || len(accountID) != 32 || backend.Host == "" {
		return StateCredentials{}, fmt.Errorf("R2 endpoint must identify a Cloudflare account")
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return StateCredentials{}, fmt.Errorf("temporary R2 credentials require a bounded operation deadline")
	}
	ttl := math.Ceil(time.Until(deadline).Seconds()) + stateCredentialCleanupMargin.Seconds()
	if ttl <= stateCredentialCleanupMargin.Seconds() || ttl > 604800 {
		return StateCredentials{}, fmt.Errorf("operation deadline exceeds the supported temporary R2 credential lifetime")
	}
	client := cloudflare.NewClient(append(opts, option.WithAPIToken(parent.APIToken))...)
	parentID, err := verifyParentToken(ctx, client, accountID, deadline.Add(stateCredentialCleanupMargin))
	if err != nil {
		return StateCredentials{}, err
	}
	now := time.Now().Unix()
	claims := map[string]any{"bucket": backend.Host, "scope": "object-read-write", "sub": accountID, "iss": parentID, "aud": endpoint.Hostname(), "iat": now, "exp": deadline.Add(stateCredentialCleanupMargin).Unix()}
	if prefix := strings.Trim(backend.Path, "/"); prefix != "" {
		claims["paths"] = map[string]any{"prefixPaths": []string{prefix + "/"}}
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return StateCredentials{}, fmt.Errorf("encode temporary R2 credential claims")
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	unsigned := header + "." + base64.RawURLEncoding.EncodeToString(payload)
	// R2 derives the permanent S3 SK from the parent API token value. Do not persist it.
	parentHash := sha256.Sum256([]byte(parent.APIToken))
	mac := hmac.New(sha256.New, []byte(hex.EncodeToString(parentHash[:])))
	_, _ = mac.Write([]byte(unsigned)) // hash.Hash.Write always returns a nil error.
	signed := unsigned + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	temporaryHash := sha256.Sum256([]byte(signed))
	return StateCredentials{AccessKeyID: parentID, SecretAccessKey: hex.EncodeToString(temporaryHash[:]), SessionToken: base64.StdEncoding.EncodeToString([]byte("jwt/" + signed)), Passphrase: parent.Passphrase}, nil
}

// Account-owned and user-owned R2 tokens have separate verification endpoints.
func verifyParentToken(ctx context.Context, client *cloudflare.Client, accountID string, validThrough time.Time) (string, error) {
	verified, err := client.Accounts.Tokens.Verify(ctx, accounts.TokenVerifyParams{AccountID: cloudflare.F(accountID)})
	if err == nil {
		return usableParentToken(verified.ID, string(verified.Status), verified.ExpiresOn, validThrough)
	}
	apiError, ok := errors.AsType[*cloudflare.Error](err)
	if !ok || (apiError.StatusCode != 401 && apiError.StatusCode != 403 && apiError.StatusCode != 404) {
		return "", fmt.Errorf("verify R2 account token failed")
	}
	userToken, err := client.User.Tokens.Verify(ctx)
	if err != nil {
		return "", fmt.Errorf("verify R2 parent token failed")
	}
	return usableParentToken(userToken.ID, string(userToken.Status), userToken.ExpiresOn, validThrough)
}

func usableParentToken(id, status string, expires, validThrough time.Time) (string, error) {
	if id == "" || status != "active" {
		return "", fmt.Errorf("R2 parent token is not active")
	}
	if !expires.IsZero() && expires.Before(validThrough) {
		return "", fmt.Errorf("R2 parent token expires before the operation and cleanup deadline")
	}
	return id, nil
}
