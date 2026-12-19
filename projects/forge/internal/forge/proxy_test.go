package forge

import (
	"net/http"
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
