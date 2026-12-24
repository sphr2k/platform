package evidence

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRegistryEvidenceReplaysWithoutCredentialsOrNetwork(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "secret")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"proof":"signed"}`)
	}))
	request, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/v2/test/manifests/sha256:abc", nil)
	request.Header.Set("Authorization", "Bearer private-token")
	capture := newEvidenceTransport(http.DefaultTransport, nil, false)
	response, err := capture.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	srv.Close()
	evidence := capture.snapshot()
	if len(evidence) != 1 {
		t.Fatalf("evidence missing: %d", len(evidence))
	}
	for _, proof := range evidence {
		if proof.Header.Get("Set-Cookie") != "" {
			t.Fatal("credential header persisted")
		}
	}
	path := t.TempDir() + "/proof"
	if err := writeProof(path, evidence); err != nil {
		t.Fatal(err)
	}
	restored, err := readProof(path)
	if err != nil {
		t.Fatal(err)
	}
	replay := newEvidenceTransport(nil, restored, true)
	response, err = replay.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if !strings.Contains(string(body), "signed") {
		t.Fatal("evidence not restored")
	}
	missing := request.Clone(request.Context())
	missing.URL.Path = "/v2/test/manifests/missing"
	if _, err = replay.RoundTrip(missing); err == nil {
		t.Fatal("missing proof allowed")
	}
}

func TestRegistryTokenExchangeIsNotEvidence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"token":"private"}`) }))
	defer srv.Close()
	for _, path := range []string{"/token?scope=repository:test:pull", "/v2/test/blobs/token?service=registry"} {
		capture := newEvidenceTransport(http.DefaultTransport, nil, false)
		request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+path, nil)
		response, err := capture.RoundTrip(request)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if len(capture.snapshot()) != 0 {
			t.Fatal("token response retained as proof")
		}
	}
}
