package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const (
	dnsRead       = "DNS Read"
	dnsWrite      = "DNS Write"
	zoneRead      = "Zone Read"
	accountRead   = "Account Settings Read"
	deleteLimited = "delete-limited"
	metadataRead  = "Workers Metadata Read-Only"

	apiAccount = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	apiZone    = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	apiOther   = "cccccccccccccccccccccccccccccccc"
	apiRoot    = "secret-root"
	apiPath    = "/client/v4/accounts/" + apiAccount + "/tokens"
)

func TestAPIGrantPairs(t *testing.T) {
	grants := []APIGrant{{"", []string{metadataRead}}, {apiZone, []string{dnsRead}}, {apiOther, []string{dnsWrite}}, {apiZone, []string{zoneRead}}}
	if !CoversAPI(grants, []APIGrant{{apiZone, []string{zoneRead, dnsRead}}}) || CoversAPI(grants, nil) {
		t.Fatal("incorrect union")
	}
	for _, g := range []APIGrant{
		{apiZone, []string{dnsWrite}}, {apiOther, []string{dnsRead}},
		{"", []string{"Workers Metadata Read"}}, {"", []string{"Account API Tokens Write"}}, {"", []string{"Account API Tokens Read"}},
		{"", []string{dnsRead}}, {apiZone, []string{metadataRead}},
		{"*", []string{zoneRead}}, {apiZone, []string{"*"}}, {apiZone, nil}, {apiZone, []string{dnsRead, dnsRead}},
	} {
		if CoversAPI(grants, []APIGrant{g}) {
			t.Errorf("allowed %+v", g)
		}
	}
}

type apiTransport func(*http.Request) (*http.Response, error)

func (f apiTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func apiReply(code int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
}
func apiMock(t *testing.T, next apiTransport) apiTransport {
	return func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.cloudflare.com" || r.URL.Scheme != "https" || !strings.HasPrefix(r.URL.Path, apiPath) || r.Header.Get("Authorization") != "Bearer "+apiRoot {
			t.Error("wrong account token request")
		}
		if r.URL.Path == apiPath+"/permission_groups" && r.Method == http.MethodGet {
			return apiReply(200, fmt.Sprintf(`{"success":true,"result":[
 {"id":%q,"name":"Account Settings Read","is_selectable":true,"scopes":["com.cloudflare.api.account"]},
 {"id":%q,"name":"DNS Write","is_selectable":true,"scopes":["com.cloudflare.api.account.zone"]},
 {"id":%q,"name":"DNS Read","is_selectable":false,"scopes":["com.cloudflare.api.account.zone"]},
 {"id":%q,"name":"Zone Read","is_selectable":true,"scopes":["com.cloudflare.api.account"]}]}`, apiZone, apiOther, apiAccount, "dddddddddddddddddddddddddddddddd"))
		}
		if r.Method == http.MethodGet && r.URL.Query().Get("include_expired") != "true" {
			t.Error("expired tokens omitted")
		}
		return next(r)
	}
}
func apiList(tokens ...apiToken) (*http.Response, error) {
	data, _ := json.Marshal(append([]apiToken{}, tokens...))
	return apiReply(200, `{"success":true,"result":`+string(data)+"}")
}
func TestAPIIssue(t *testing.T) {
	var posts int
	var token apiToken
	a, err := newAPI(t.Context(), testBoundary, apiAccount, apiRoot, 1, time.Hour, nil, apiMock(t, func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet {
			if token.ID != "" {
				return apiList(token)
			}
			return apiList()
		}
		posts++
		var in apiCreate
		if r.Method != http.MethodPost || r.URL.Path != apiPath || json.NewDecoder(r.Body).Decode(&in) != nil {
			t.Fatal("bad create")
		}
		want := []apiPolicy{{"allow", map[string]string{accountScope + "." + apiAccount: "*"}, []apiObjectID{{apiZone}}}, {"allow", map[string]string{zoneScope + "." + apiZone: "*"}, []apiObjectID{{apiOther}}}}
		if !reflect.DeepEqual(in.Policies, want) || time.Until(in.Expires) > 5*time.Minute || time.Until(in.Expires) < 298*time.Second {
			t.Fatalf("bad payload %+v", in)
		}
		token = apiToken{apiOther, in.Name, in.Expires}
		in.Policies[0], in.Policies[1] = in.Policies[1], in.Policies[0]
		return apiCreated(token.ID, in)
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dnsRead, zoneRead} {
		if _, err = a.Issue(t.Context(), []APIGrant{{apiZone, []string{p}}}, time.Minute); err == nil {
			t.Error("unavailable group accepted")
		}
	}
	req := []APIGrant{{"", []string{accountRead}}, {apiZone, []string{dnsWrite}}}
	got, err := a.Issue(t.Context(), req, 5*time.Minute)
	if err != nil || got != (APICredential{"issued", token.Expires, token.ID}) {
		t.Fatal("incorrect credential", err)
	}
	if _, err = a.Issue(t.Context(), req, time.Minute); !errors.Is(err, ErrLimited) || posts != 1 {
		t.Fatal("cap bypassed")
	}
}

func TestAPIRevoke(t *testing.T) {
	var live, deleted []string
	refuse := false
	a, err := newAPI(t.Context(), testBoundary, apiAccount, apiRoot, 1, time.Hour, nil, apiMock(t, func(r *http.Request) (*http.Response, error) {
		switch r.Method {
		case http.MethodGet:
			// The inventory lags behind and never shows the new token.
			return apiList()
		case http.MethodDelete:
			if refuse {
				return apiReply(500, apiRoot)
			}
			id := strings.TrimPrefix(r.URL.Path, apiPath+"/")
			deleted = append(deleted, id)
			return apiReply(200, fmt.Sprintf(`{"success":true,"result":{"id":%q}}`, id))
		}
		var in apiCreate
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Fatal(err)
		}
		live = append(live, in.Name)
		return apiCreated(apiOther, in)
	}))
	if err != nil {
		t.Fatal(err)
	}
	req := []APIGrant{{apiZone, []string{dnsWrite}}}
	if _, err := a.Issue(t.Context(), req, time.Minute); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"", "foreign", apiRoot, apiOther} {
		if _, err := a.Revoke(t.Context(), value); !errors.Is(err, ErrUnknownToken) {
			t.Errorf("%q: %v", value, err)
		}
	}
	refuse = true
	if _, err := a.Revoke(t.Context(), "issued"); err == nil || errors.Is(err, ErrUnknownToken) || strings.Contains(err.Error(), apiRoot) {
		t.Fatal("failed deletion was not reported", err)
	}
	if _, err := a.Issue(t.Context(), req, time.Minute); !errors.Is(err, ErrLimited) {
		t.Fatal("a token that still exists does not count", err)
	}
	refuse = false
	if id, err := a.Revoke(t.Context(), "issued"); err != nil || id != apiOther || !reflect.DeepEqual(deleted, []string{apiOther}) {
		t.Fatal("not revoked", id, err, deleted)
	}
	if _, err := a.Revoke(t.Context(), "issued"); !errors.Is(err, ErrUnknownToken) || len(deleted) != 1 {
		t.Fatal("revoked twice", err)
	}
	if _, err := a.Issue(t.Context(), req, time.Minute); err != nil || len(live) != 2 {
		t.Fatal("a revoked token still counts against the budget", err)
	}
}

func TestAPIUncertainCreation(t *testing.T) {
	for _, mode := range []string{"timeout", "malformed", "429", "wrong-name"} {
		t.Run(mode, func(t *testing.T) {
			lists, posts := 0, 0
			a, err := newAPI(t.Context(), testBoundary, apiAccount, apiRoot, 1, time.Hour, nil, apiMock(t, func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet {
					lists++
					return apiList()
				}
				posts++
				switch mode {
				case "timeout":
					return nil, fmt.Errorf("%s: %w", apiRoot, context.DeadlineExceeded)
				case "429":
					return apiReply(429, apiRoot)
				case "wrong-name":
					var in apiCreate
					if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
						t.Fatal(err)
					}
					return apiReply(200, fmt.Sprintf(`{"success":true,"result":{"id":%q,"name":%q,"value":"issued","status":"active","expires_on":%q}}`, apiZone, "foreign", in.Expires.Format(time.RFC3339)))
				default:
					return apiReply(200, apiRoot)
				}
			}))
			if err != nil {
				t.Fatal(err)
			}
			req := []APIGrant{{apiZone, []string{dnsWrite}}}
			got, err := a.Issue(t.Context(), req, time.Minute)
			if got != nil || err == nil || strings.Contains(err.Error(), apiRoot) || strings.Contains(err.Error(), "issued") {
				t.Fatal("unsafe response")
			}
			if mode == "429" {
				if !errors.Is(err, ErrLimited) || len(a.pending) != 0 {
					t.Fatal("incorrect 429 handling")
				}
				return
			}
			if lists != 3 {
				t.Fatal("missing reconciliation")
			}
			if _, err = a.Issue(t.Context(), req, time.Minute); !errors.Is(err, ErrLimited) || posts != 1 {
				t.Fatal("uncertain POST replayed")
			}
		})
	}
}

func TestAPICleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		signer := API{account: apiAccount, token: apiRoot}
		past, future := time.Now().Add(-time.Minute), time.Now().Add(time.Minute)
		old := apiToken{apiAccount, signer.newName(past), past}
		live := apiToken{apiZone, signer.newName(future), future}
		foreign := apiToken{apiOther, live.Name, past}
		deleted := make(chan string, 4)
		var startupDone bool
		var page int
		_, err := newAPI(ctx, testBoundary, apiAccount, apiRoot, 2, time.Minute, nil, apiMock(t, func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet {
				page++
				if r.URL.Query().Get("page") != fmt.Sprint(page) {
					t.Error("incorrect page")
				}
				if page == 1 && !startupDone {
					data, _ := json.Marshal(old)
					return apiReply(200, `{"success":true,"result_info":{"total_count":3},"result":[`+string(data)+`]}`)
				}
				page = 0
				return apiList(live, foreign)
			}
			if page != 0 || r.Method != http.MethodDelete {
				t.Error("deleted before pagination finished")
			}
			id := strings.TrimPrefix(r.URL.Path, apiPath+"/")
			startupDone = true
			deleted <- id
			return apiReply(200, fmt.Sprintf(`{"success":true,"result":{"id":%q}}`, id))
		}))
		if err != nil {
			t.Fatal(err)
		}
		if len(deleted) != 1 || <-deleted != old.ID {
			t.Fatal("incorrect startup cleanup")
		}
		synctest.Wait()
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(deleted) != 1 || <-deleted != live.ID {
			t.Fatal("incorrect periodic cleanup")
		}
	})
}

func TestAPIPermissionPages(t *testing.T) {
	for _, ignored := range []bool{false, true} {
		calls := 0
		transport := apiTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path != apiPath+"/permission_groups" || calls > 2 {
				t.Fatal("unexpected permission query")
			}
			page, id, name := 1, apiZone, accountRead
			if calls == 2 {
				if r.URL.Query().Get("page") != "2" {
					t.Fatal("missing next page")
				}
				if !ignored {
					page, id, name = 2, apiOther, metadataRead
				}
			}
			return apiReply(200, fmt.Sprintf(`{"success":true,"result_info":{"page":%d,"per_page":1,"total_count":2},"result":[{"id":%q,"name":%q,"is_selectable":true,"scopes":["com.cloudflare.api.account"]}]}`, page, id, name))
		})
		a := API{account: apiAccount, token: apiRoot, client: &http.Client{Transport: transport}}
		err := a.loadGroups(t.Context(), testBoundary)
		if ignored && err == nil || !ignored && (err != nil || a.groups[apiGroupKey{metadataRead, accountScope}] != apiOther) {
			t.Fatalf("ignored=%v, error=%v", ignored, err)
		}
	}
}

func apiCreated(id string, in apiCreate) (*http.Response, error) {
	data, _ := json.Marshal(in.Policies)
	return apiReply(200, fmt.Sprintf(`{"success":true,"result":{"id":%q,"name":%q,"value":"issued","status":"active","expires_on":%q,"policies":%s}}`, id, in.Name, in.Expires.Format(time.RFC3339), data))
}

func TestAPIRejectAndDelete(t *testing.T) {
	for _, mode := range []string{"extended", "missing-expiry", "extra-group", "wildcard", "cross-product", "missing-policy", deleteLimited} {
		t.Run(mode, func(t *testing.T) {
			deletes := 0
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a, err := newAPI(t.Context(), testBoundary, apiAccount, apiRoot, 1, time.Hour, nil, apiMock(t, func(r *http.Request) (*http.Response, error) {
				switch r.Method {
				case http.MethodGet:
					return apiList()
				case http.MethodDelete:
					deletes++
					if _, ok := r.Context().Deadline(); !ok || r.Context().Err() != nil || r.URL.Path != apiPath+"/"+apiZone {
						t.Fatal("unbounded, canceled or misdirected cleanup")
					}
					if mode == deleteLimited {
						return apiReply(429, apiRoot)
					}
					return apiReply(200, fmt.Sprintf(`{"success":true,"result":{"id":%q}}`, apiZone))
				}
				var in apiCreate
				if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
					t.Fatal(err)
				}
				switch mode {
				case "extended", deleteLimited:
					in.Expires = in.Expires.Add(time.Hour)
				case "missing-expiry":
					in.Expires = time.Time{}
				case "extra-group":
					in.Policies[0].Groups = append(in.Policies[0].Groups, apiObjectID{apiAccount})
				case "wildcard":
					in.Policies[0].Resources = map[string]string{accountScope + ".*": "*"}
				case "cross-product":
					in.Policies[0].Resources[zoneScope+"."+apiZone] = "*"
					in.Policies[0].Groups = append(in.Policies[0].Groups, in.Policies[1].Groups...)
					in.Policies = in.Policies[:1]
				case "missing-policy":
					in.Policies = nil
				}
				cancel()
				return apiCreated(apiZone, in)
			}))
			if err != nil {
				t.Fatal(err)
			}
			req := []APIGrant{{"", []string{accountRead}}, {apiZone, []string{dnsWrite}}}
			got, err := a.Issue(ctx, req, time.Minute)
			if err == nil || got != nil || deletes != 1 || errors.Is(err, ErrLimited) != (mode == deleteLimited) {
				t.Fatal("bad rejection or cleanup", err, deletes)
			}
		})
	}
}

var testBoundary = APIBoundary{Account: []string{accountRead, metadataRead}, Zone: []string{dnsRead, dnsWrite, zoneRead}}

func TestConfiguredBoundaryDoesNotGrantAccess(t *testing.T) {
	const write = "Workers Containers Write"
	g := APIGrant{Permissions: []string{write}}
	b := APIBoundary{Account: []string{write}}
	if b.Check(g) != nil || (APIBoundary{}).Check(g) == nil || b.Check(APIGrant{Zone: apiZone, Permissions: g.Permissions}) == nil {
		t.Fatal("incorrect account boundary")
	}
	if CoversAPI([]APIGrant{{Permissions: []string{accountRead}}}, []APIGrant{g}) {
		t.Fatal("boundary substituted for grant")
	}
	for _, bad := range [][]string{{"*"}, {write, write}, {" "}, {"DNS *"}, {"Account API Tokens Read"}, {"Account API Tokens Write"}, {"api tokens write"}} {
		if (APIBoundary{Account: bad}).Validate() == nil {
			t.Fatal("invalid boundary accepted")
		}
	}
}
