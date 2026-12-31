package forge

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestNormalizeRegistryURL(t *testing.T) {
	u, _ := url.Parse("https://forge.example.invalid")
	tests := []struct{ name, input, expected string }{
		{"upload upstream", "https://ghcr.io/v2/sphr2k/sample/blobs/uploads/uuid?state=abc%2F123&digest=sha256%3Aaa", "/v2/sphr2k/sample/blobs/uploads/uuid?state=abc%2F123&digest=sha256%3Aaa"},
		{"upload public", "https://forge.example.invalid/v2/sphr2k/sample/blobs/uploads/uuid?state=abc", "/v2/sphr2k/sample/blobs/uploads/uuid?state=abc"},
		{"root relative", "/v2/sphr2k/sample/blobs/uploads/uuid", "/v2/sphr2k/sample/blobs/uploads/uuid"},
		{"external GitHub CDN", "https://pkg-containers.githubusercontent.com/unsigned/x?sig=token", "https://pkg-containers.githubusercontent.com/unsigned/x?sig=token"},
		{"other host", "https://evil.example/v2/sphr2k/sample/blobs/uploads/uuid", "https://evil.example/v2/sphr2k/sample/blobs/uploads/uuid"},
		{"user info", "https://evil@ghcr.io/v2/sphr2k/sample/blobs/uploads/uuid", "https://evil@ghcr.io/v2/sphr2k/sample/blobs/uploads/uuid"},
		{"other path", "https://ghcr.io/token?scope=repository:abc:push", "https://ghcr.io/token?scope=repository:abc:push"},
		{"OCI link", `<https://ghcr.io/v2/sphr2k/sample/tags/list?n=1>; rel="next"`, `</v2/sphr2k/sample/tags/list?n=1>; rel="next"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := normalizeRegistryURL(tt.input, "ghcr.io", u); got != tt.expected {
				t.Fatalf("got %q want %q", got, tt.expected)
			}
		})
	}
}
func TestDecodeOCIIdentity(t *testing.T) {
	token := "header.payload.signature"
	for _, h := range []http.Header{{"Authorization": []string{"Bearer " + token}}, {"Authorization": []string{"Basic b2lkYzpoZWFkZXIucGF5bG9hZC5zaWduYXR1cmU="}}} {
		got, err := decodeOCIIdentity(h)
		if err != nil || got != token {
			t.Fatalf("unexpected parsed identity %q, %v", got, err)
		}
	}
	for _, h := range []http.Header{
		{"Authorization": []string{"Bearer a", "Bearer b"}},
		{"Authorization": []string{"Basic ZXZpbDp0b2tlbg=="}},
		{"Authorization": []string{"Bearer credential with spaces"}},
		{},
	} {
		if _, err := decodeOCIIdentity(h); err == nil {
			t.Fatalf("accepted unsafe header: %q", h)
		}
	}
	if strings.Contains(normalizeRegistryURL("https://pkg-containers.githubusercontent.com/b?sig=abc", "ghcr.io", nil), "/v2/") {
		t.Fatal("CDN unexpectedly changed")
	}
}

func TestRegistryProxyFollowsPolicy(t *testing.T) {
	const policy = `apiVersion: forge/v1
issuers:
  - {id: oci, issuer: https://oci.test, audiences: [oci], usages: [oci]}
  - {id: sts, issuer: https://sts.test, audiences: [sts], usages: [sts]}
principals:
  - {id: puller, issuer: oci, condition: 'true'}
  - {id: reader, issuer: sts, condition: 'true'}
grants:
  - principal: reader
    github:
      scope: {owner: sphr2k, repositories: {selection: all}}
      permissions: {repository: {contents: read}}
`
	for _, tc := range []struct {
		name, policy string
		enabled      bool
	}{
		{"no OCI grant", policy, false},
		{"OCI grant", policy + "  - principal: puller\n    oci: {repositories: ['sphr2k/*'], actions: [pull]}\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth, _, err := ParsePolicy([]byte(tc.policy))
			if err != nil {
				t.Fatal(err)
			}
			if auth.HasOCI() != tc.enabled {
				t.Fatalf("HasOCI is %t, want %t", !tc.enabled, tc.enabled)
			}
		})
	}
	handler := NewHTTPHandler(nil, nil, http.NotFoundHandler(), "https://forge.test", slog.New(slog.DiscardHandler))
	for path, want := range map[string]int{"/v2/": 404, "/v2/sphr2k/test/manifests/latest": 404, "/health/ready": 200} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != want {
			t.Fatalf("%s returned %d without a registry proxy, want %d", path, w.Code, want)
		}
	}
}
