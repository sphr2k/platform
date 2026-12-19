package cloudflare

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
)

// R2FromToken resolves the account token ID once, before serving exchanges.
// https://developers.cloudflare.com/r2/api/tokens/
func R2FromToken(ctx context.Context, account, token string) (*R2, error) {
	return r2FromToken(ctx, account, token, http.DefaultTransport)
}

func r2FromToken(ctx context.Context, account, token string, transport http.RoundTripper) (*R2, error) {
	if !apiID.MatchString(account) || token == "" || strings.ContainsAny(token, " \r\n\t") {
		return nil, errors.New("invalid Cloudflare account token configuration")
	}
	a := &API{account: account, token: token, client: accountClient(transport)}
	var response apiResponse[struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}]
	if err := apiCall(a, ctx, http.MethodGet, "/verify", nil, &response); err != nil {
		return nil, err
	}
	if response.Result.Status != "active" || !apiID.MatchString(response.Result.ID) {
		return nil, errors.New("inactive Cloudflare account token or invalid token ID")
	}
	sum := sha256.Sum256([]byte(token))
	return NewR2(account, response.Result.ID, hex.EncodeToString(sum[:]))
}
