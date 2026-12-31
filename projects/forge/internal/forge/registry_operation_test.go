package forge

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
)

const testDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestParseOperation(t *testing.T) {
	const repo = "/v2/sphr2k/app"
	escaped := strings.Replace(testDigest, ":", "%3A", 1)
	for _, tc := range []struct{ method, path, query, action, mountFrom, target string }{
		{"GET", repo + "/tags/list", "", pullAction, "", repo + "/tags/list"},
		{"GET", repo + "/tags/list", "n=10&last=v1.0", pullAction, "", repo + "/tags/list?last=v1.0&n=10"},
		{"GET", repo + "/manifests/v1.0", "", pullAction, "", repo + "/manifests/v1.0"},
		{"HEAD", repo + "/manifests/" + testDigest, "", pullAction, "", repo + "/manifests/" + testDigest},
		{"PUT", repo + "/manifests/latest", "", pushAction, "", repo + "/manifests/latest"},
		{"GET", repo + "/referrers/" + testDigest, "artifactType=application/vnd.example%2Bjson", pullAction, "", repo + "/referrers/" + testDigest + "?artifactType=application%2Fvnd.example%2Bjson"},
		{"GET", repo + "/blobs/" + testDigest, "", pullAction, "", repo + "/blobs/" + testDigest},
		{"HEAD", repo + "/blobs/" + testDigest, "", pullAction, "", repo + "/blobs/" + testDigest},
		{"POST", repo + "/blobs/uploads/", "", pushAction, "", repo + "/blobs/uploads/"},
		{"POST", repo + "/blobs/uploads/", "digest=" + testDigest, pushAction, "", repo + "/blobs/uploads/?digest=" + escaped},
		{"POST", repo + "/blobs/uploads/", "mount=" + testDigest + "&from=sphr2k/base", pushAction, "sphr2k/base", repo + "/blobs/uploads/?from=sphr2k%2Fbase&mount=" + escaped},
		{"GET", repo + "/blobs/uploads/session-1", "", pushAction, "", repo + "/blobs/uploads/session-1"},
		{"PATCH", repo + "/blobs/uploads/session-1", "state=a%2Fb", pushAction, "", repo + "/blobs/uploads/session-1?state=a%2Fb"},
		{"PUT", repo + "/blobs/upload/6.3197dd8e-564a", "digest=" + testDigest, pushAction, "", repo + "/blobs/upload/6.3197dd8e-564a?digest=" + escaped},
	} {
		op, err := ParseOperation(tc.method, tc.path, tc.query)
		if err != nil {
			t.Errorf("%s %s?%s: %v", tc.method, tc.path, tc.query, err)
			continue
		}
		if op.Repo != "sphr2k/app" || op.Action != tc.action || op.MountFrom != tc.mountFrom || op.Root || op.target().String() != tc.target {
			t.Errorf("%s %s?%s became %+v for %s", tc.method, tc.path, tc.query, op, op.target())
		}
	}
	if op, err := ParseOperation("GET", "/v2/", ""); err != nil || !op.Root || op.target().String() != "/v2/" {
		t.Errorf("registry root became %+v, %v", op, err)
	}
	for _, tc := range [][3]string{
		{"POST", "/v2/", ""},
		{"GET", "/v2/_catalog", ""},
		{"GET", "/token", ""},
		{"DELETE", repo + "/manifests/latest", ""},
		{"POST", repo + "/manifests/latest", ""},
		{"PUT", repo + "/blobs/" + testDigest, ""},
		{"GET", repo + "/blobs/uploads/", ""},
		// Dot segments and other forms of a second path.
		{"GET", repo + "/manifests/..", ""},
		{"GET", repo + "/manifests/../../other/manifests/latest", ""},
		{"GET", "/v2/sphr2k/../other/manifests/latest", ""},
		{"GET", "/v2/sphr2k//app/manifests/latest", ""},
		{"GET", repo + "/blobs/../manifests/latest", ""},
		{"GET", repo + "/blobs/" + testDigest + "/..", ""},
		{"GET", repo + "/referrers/..", ""},
		{"PATCH", repo + "/blobs/uploads/..", ""},
		{"PATCH", repo + "/blobs/uploads/session/../../other", ""},
		{"GET", repo + "/manifests/%2e%2e", ""},
		{"GET", "/v2/SPHR2K/app/manifests/latest", ""},
		// A mount that the policy could not check.
		{"POST", repo + "/blobs/uploads", "mount=" + testDigest + "&from=sphr2k/base"},
		{"POST", repo + "/blobs/uploads/", "mount=" + testDigest + "&from=sphr2k/base&from=other/app"},
		{"POST", repo + "/blobs/uploads/", "mount=" + testDigest + "&mount=" + testDigest + "&from=sphr2k/base"},
		{"POST", repo + "/blobs/uploads/", "mount=" + testDigest},
		{"POST", repo + "/blobs/uploads/", "from=sphr2k/base"},
		{"POST", repo + "/blobs/uploads/", "mount=" + testDigest + "&from=../other"},
		{"POST", repo + "/blobs/uploads/", "mount=" + testDigest + ";from=other/app"},
		{"PUT", repo + "/blobs/uploads/session-1", "mount=" + testDigest + "&from=other/app"},
		{"PUT", repo + "/blobs/uploads/session-1", "digest=" + testDigest + "&digest=" + testDigest},
		{"GET", repo + "/manifests/latest", "from=other/app"},
		{"GET", repo + "/tags/list", "n=many"},
	} {
		if op, err := ParseOperation(tc[0], tc[1], tc[2]); err == nil {
			t.Errorf("%s %s?%s was accepted as %+v", tc[0], tc[1], tc[2], op)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRegistryAudit(t *testing.T) {
	auth, issuers, err := ParsePolicy([]byte(`apiVersion: forge/v1
issuers:
  - {id: oci, issuer: https://oci.test, audiences: [oci], usages: [oci]}
principals:
  - {id: puller, issuer: oci, condition: 'true'}
grants:
  - principal: puller
    oci: {repositories: ['sphr2k/*'], actions: [pull]}
`))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth.issuers = testIssuers(key, issuers...)
	registry, err := name.NewRegistry("registry.test")
	if err != nil {
		t.Fatal(err)
	}
	var sent []string
	var failure error
	upstream := &Upstream{
		registry: registry,
		tokens:   map[string]cachedToken{"repository:sphr2k/app:pull": {"upstream-secret", time.Now().Add(time.Hour)}},
		client: roundTrip(func(r *http.Request) (*http.Response, error) {
			sent = append(sent, r.URL.String()+" "+r.Header.Get("Authorization"))
			header := http.Header{"Location": {"https://cdn.test/blob?sig=signed-secret"}}
			return &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: header, Body: io.NopCloser(strings.NewReader("")), Request: r}, failure
		}),
	}
	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, nil))
	handler := NewHTTPHandler(auth, upstream, http.NotFoundHandler(), "https://forge.test", log)
	identity := signTestJWT(t, key, "https://oci.test", "oci")
	const blob = "/v2/sphr2k/app/blobs/" + testDigest
	for _, tc := range []struct {
		method, target, identity string
		status                   int
		outcome, action          string
	}{
		{"GET", blob, identity, http.StatusTemporaryRedirect, "allowed", pullAction},
		{"PUT", "/v2/sphr2k/app/manifests/latest", identity, http.StatusForbidden, "permission_denied", pushAction},
		{"GET", "/v2/sphr2k/app/manifests/latest?from=private-canary", identity, http.StatusForbidden, "invalid_request", ""},
		{"GET", blob, "", http.StatusUnauthorized, "invalid_identity", ""},
		{"GET", blob, "a.b.c", http.StatusUnauthorized, "invalid_identity", ""},
		{"GET", blob, identity, http.StatusBadGateway, "oci_upstream_error", pullAction},
	} {
		logs.Reset()
		if tc.outcome == "oci_upstream_error" {
			failure = io.ErrUnexpectedEOF
		}
		r := httptest.NewRequest(tc.method, tc.target, nil)
		if tc.identity != "" {
			r.Header.Set("Authorization", "Bearer "+tc.identity)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Errorf("%s %s returned %d, want %d", tc.method, tc.target, w.Code, tc.status)
		}
		checkAudit(t, logs.Bytes(), tc.outcome)
		requested := `"requested":null`
		if tc.action != "" {
			requested = `"requested":{"action":"` + tc.action + `","repository":"sphr2k/app"}`
		}
		if !strings.Contains(logs.String(), requested) {
			t.Errorf("%s: no %s in %s", tc.outcome, requested, &logs)
		}
		for _, secret := range []string{identity, "secret", "private-canary"} {
			if strings.Contains(logs.String(), secret) {
				t.Errorf("the audit event contains %q", secret)
			}
		}
	}
	const want = "https://registry.test" + blob + " Bearer upstream-secret"
	if len(sent) != 2 || sent[0] != want || sent[1] != want {
		t.Errorf("the registry received %q", sent)
	}
}
