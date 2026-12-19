package cloudflare

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestAccountBootstrap(t *testing.T) {
	const wantKey = "b65912f282c933092c4aff485a2d8ef75fdcd337beecc40dced57f79114f7d3b"
	calls := 0
	transport := apiTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.String() != "https://api.cloudflare.com"+apiPath+"/verify" ||
			r.Header.Get("Authorization") != "Bearer "+apiRoot || r.Body != nil {
			t.Fatal("unexpected verification request")
		}
		return apiReply(200, fmt.Sprintf(`{"success":true,"result":{"id":%q,"status":"active"}}`, apiOther))
	})
	parent, err := r2FromToken(t.Context(), apiAccount, apiRoot, transport)
	if err != nil || calls != 1 || parent.accountID != apiAccount || parent.accessKeyID != apiOther || parent.secretAccessKey != wantKey {
		t.Fatal("unexpected R2 parent")
	}
	for _, token := range []string{"", " ", apiRoot + "\n"} {
		if _, err := r2FromToken(t.Context(), apiAccount, token, transport); err == nil || calls != 1 {
			t.Fatal("invalid token reached verification")
		}
	}
}

func TestAccountBootstrapFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		code int
		body string
	}{
		{403, apiRoot}, {429, apiRoot}, {200, apiRoot},
		{200, fmt.Sprintf(`{"success":false,"result":{"id":%q,"status":"active"}}`, apiOther)},
		{200, fmt.Sprintf(`{"success":true,"result":{"id":%q,"status":"disabled"}}`, apiOther)},
		{200, `{"success":true,"result":{"status":"active","id":"secret-root"}}`},
	} {
		parent, err := r2FromToken(t.Context(), apiAccount, apiRoot, apiTransport(func(*http.Request) (*http.Response, error) {
			return apiReply(tc.code, tc.body)
		}))
		if parent != nil || err == nil || strings.Contains(err.Error(), apiRoot) {
			t.Fatal("unsafe verification failure")
		}
	}
}
