package cloudflare

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

type apiResponse[T any] struct {
	Success bool `json:"success"`
	Result  T    `json:"result"`
	Info    struct {
		Page    int  `json:"page"`
		Total   *int `json:"total_count"`
		Pages   int  `json:"total_pages"`
		PerPage int  `json:"per_page"`
	} `json:"result_info"`
}
type apiToken struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Expires time.Time `json:"expires_on"`
}

// Never expose response bodies, upstream messages or arbitrary transport errors.
func apiCall[T any](a *API, ctx context.Context, method, path string, payload any, out *apiResponse[T]) error {
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return errAPI
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://api.cloudflare.com/client/v4/accounts/"+a.account+"/tokens"+path, body)
	if err != nil {
		return errAPI
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := a.client.Do(req)
	if err != nil {
		return errAPI
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode == http.StatusTooManyRequests {
		return ErrLimited
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return errAPI
	}
	const maxBody = 4 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil || len(data) > maxBody || json.Unmarshal(data, out) != nil {
		return errAPI
	}
	if !out.Success {
		return errAPI
	}
	return nil
}

type apiPermissionGroup struct {
	Name       string   `json:"name"`
	ID         string   `json:"id"`
	Selectable bool     `json:"is_selectable"`
	Scopes     []string `json:"scopes"`
}

func (a *API) loadGroups(ctx context.Context, boundary APIBoundary) error {
	if err := boundary.Validate(); err != nil {
		return err
	}
	groups, err := apiPages[apiPermissionGroup](a, ctx, "/permission_groups", func(g apiPermissionGroup) string { return g.ID })
	if err != nil {
		return err
	}
	a.groups = make(map[apiGroupKey]string)
	for _, g := range groups {
		if !g.Selectable {
			continue
		}
		for _, scope := range []string{accountScope, zoneScope} {
			if !boundary.allows(g.Name, scope) || !slices.Contains(g.Scopes, scope) {
				continue
			}
			key := apiGroupKey{g.Name, scope}
			if !apiID.MatchString(g.ID) || a.groups[key] != "" {
				return errAPI
			}
			a.groups[key] = g.ID
		}
	}
	if len(a.groups) == 0 {
		return errAPI
	}
	return nil
}

// Bind the marker to this account, exact expiry and bootstrap credential.
// Rotation deliberately forfeits cleanup of old names rather than guessing ownership.
const apiPrefix = "forge-v1-"

func (a *API) signature(nonce string, expires time.Time) string {
	mac := hmac.New(sha256.New, []byte(a.token))
	_, _ = fmt.Fprintf(mac, "%s%s/%s/%d", apiPrefix, a.account, nonce, expires.Unix())
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}
func (a *API) newName(expires time.Time) string {
	nonce := make([]byte, 12)
	rand.Read(nonce)
	s := base64.RawURLEncoding.EncodeToString(nonce)
	return apiPrefix + s + "-" + a.signature(s, expires)
}
func (a *API) owns(t apiToken) bool {
	s, ok := strings.CutPrefix(t.Name, apiPrefix)
	return ok && len(s) == 16+1+22 && s[16] == '-' && !t.Expires.IsZero() && t.Expires.Nanosecond() == 0 &&
		hmac.Equal([]byte(s[17:]), []byte(a.signature(s[:16], t.Expires)))
}

// Fetch a complete snapshot before deleting anything. Token listing supports
// page/per_page. The permission-group endpoint documents result_info but only
// name/scope filters, so use its default GET first and follow pagination only
// when advertised. Reject ignored page parameters or truncated inventories.
// https://developers.cloudflare.com/api/accounts/tokens/permission-groups/methods/list/
func apiPages[T any](a *API, ctx context.Context, endpoint string, idOf func(T) string) ([]T, error) {
	var items []T
	var total *int
	seen := map[string]bool{}
	for page := 1; page <= 1000; page++ {
		var out apiResponse[[]T]
		path := endpoint
		if endpoint == "" {
			path = fmt.Sprintf("?include_expired=true&page=%d&per_page=20", page)
		} else if page > 1 {
			path += fmt.Sprintf("?page=%d", page)
		}
		if err := apiCall(a, ctx, http.MethodGet, path, nil, &out); err != nil {
			return nil, err
		}
		info := out.Info
		if out.Result == nil || info.Page != 0 && info.Page != page {
			return nil, errAPI
		}
		for _, item := range out.Result {
			id := idOf(item)
			if id == "" || seen[id] {
				return nil, errAPI
			}
			seen[id] = true
			items = append(items, item)
		}
		if info.Total != nil {
			if total != nil && *total != *info.Total {
				return nil, errAPI
			}
			total = info.Total
		}
		switch {
		case total != nil:
			if len(items) == *total {
				return items, nil
			}
			if len(items) > *total {
				return nil, errAPI
			}
		case info.Pages > 0:
			if page == info.Pages {
				return items, nil
			}
		default:
			size := info.PerPage
			if size <= 0 && endpoint == "" {
				size = 20
			}
			if size <= 0 || len(out.Result) < size {
				return items, nil
			}
		}
		if len(out.Result) == 0 {
			return nil, errAPI
		}
	}
	return nil, errAPI
}

func (a *API) reconcile(ctx context.Context) (int, error) {
	tokens, err := apiPages[apiToken](a, ctx, "", func(t apiToken) string {
		if !apiID.MatchString(t.ID) {
			return ""
		}
		return t.ID
	})
	if err != nil {
		return 0, err
	}
	now := time.Now()
	count := 0
	for _, t := range tokens {
		if !a.owns(t) {
			continue
		}
		delete(a.pending, t.Name)
		if t.Expires.After(now) {
			count++
			continue
		}
		if err := a.deleteToken(ctx, t.ID); err != nil {
			return 0, err
		}
		a.logger.Info("Expired Cloudflare token deleted", "token_id", t.ID)
	}
	for name, expiry := range a.pending {
		if !expiry.After(now) {
			delete(a.pending, name)
		}
	}
	a.issued.Range(func(key, value any) bool {
		if !value.(issuedToken).expires.After(now) {
			a.issued.Delete(key)
		}
		return true
	})
	return count + len(a.pending), nil
}

func (a *API) deleteToken(ctx context.Context, id string) error {
	var out apiResponse[apiObjectID]
	if err := apiCall(a, ctx, http.MethodDelete, "/"+id, nil, &out); err != nil {
		return err
	}
	if out.Result.ID != id {
		return errAPI
	}
	return nil
}
