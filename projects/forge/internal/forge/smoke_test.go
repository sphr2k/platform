package forge

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	smokeRepository = "/v2/sphr2k/test"
	// smokeMountSource holds every blob, so that the test can mount one from there.
	smokeMountSource = "sphr2k/base"
	smokeState       = "a/b="
	smokeManifest    = "application/vnd.oci.image.manifest.v1+json"
)

func ociDigest(data []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(data)) }

// smokeIssuer serves the discovery document and the key of an OIDC issuer.
func smokeIssuer(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	reply := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, body)
		}
	}
	mux.HandleFunc("/.well-known/openid-configuration", reply(fmt.Sprintf(
		`{"issuer":%q,"jwks_uri":%q,"authorization_endpoint":%q,"response_types_supported":["id_token"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}`,
		server.URL, server.URL+"/keys", server.URL+"/authorize")))
	mux.HandleFunc("/keys", reply(fmt.Sprintf(`{"keys":[{"kty":"RSA","use":"sig","kid":"fixture","alg":"RS256","n":%q,"e":%q}]}`,
		base64.RawURLEncoding.EncodeToString(key.N.Bytes()), base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()))))
	return server.URL
}

// smokeRegistry is an upstream registry in memory. Like GHCR it hands out a bearer token for
// the credential of Forge and accepts nothing else, so an identity that Forge forwards fails.
type smokeRegistry struct {
	*httptest.Server
	mu        sync.Mutex
	uploads   map[string][]byte
	blobs     map[string][]byte
	manifests map[string][]byte
}

func newSmokeRegistry(t *testing.T) *smokeRegistry {
	t.Helper()
	registry := &smokeRegistry{uploads: map[string][]byte{}, blobs: map[string][]byte{}, manifests: map[string][]byte{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v2/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	})
	mux.HandleFunc("POST "+smokeRepository+"/blobs/uploads/{$}", registry.startUpload)
	mux.HandleFunc("GET "+smokeRepository+"/blobs/upload/{session}", registry.uploadStatus)
	mux.HandleFunc("PATCH "+smokeRepository+"/blobs/upload/{session}", registry.appendUpload)
	mux.HandleFunc("PUT "+smokeRepository+"/blobs/upload/{session}", registry.finishUpload)
	mux.HandleFunc("GET "+smokeRepository+"/blobs/{digest}", registry.blob)
	mux.HandleFunc("PUT "+smokeRepository+"/manifests/{reference}", registry.putManifest)
	mux.HandleFunc("GET "+smokeRepository+"/manifests/{reference}", registry.manifest)
	mux.HandleFunc("GET "+smokeRepository+"/referrers/{digest}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
		_, _ = io.WriteString(w, `{"schemaVersion":2,"manifests":[]}`)
	})
	registry.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			if user, password, ok := r.BasicAuth(); !ok || user != "smoke" || password != "smoke-secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"token":"upstream-token","expires_in":120}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer upstream-token" {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="smoke-registry"`, registry.URL))
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"errors":[{"code":"UNAUTHORIZED"}]}`)
			return
		}
		registry.mu.Lock()
		defer registry.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(registry.Close)
	return registry
}

// session answers with an absolute Location, which Forge has to rewrite. Like GHCR it says blobs/upload, and it
// adds a state that the client has to return.
func (s *smokeRegistry) session(w http.ResponseWriter, id string, status int) {
	w.Header().Set("Location", s.URL+smokeRepository+"/blobs/upload/"+id+"?state="+url.QueryEscape(smokeState))
	w.Header().Set("Docker-Upload-UUID", id)
	w.Header().Set("Range", fmt.Sprintf("0-%d", max(0, len(s.uploads[id])-1)))
	w.WriteHeader(status)
}

// upload returns the content that the session of the request has received so far.
func (s *smokeRegistry) upload(w http.ResponseWriter, r *http.Request) (string, []byte, bool) {
	id := r.PathValue("session")
	content, exists := s.uploads[id]
	if !exists || r.URL.Query().Get("state") != smokeState {
		http.Error(w, "unknown session", http.StatusNotFound)
		return "", nil, false
	}
	return id, content, true
}

func (s *smokeRegistry) uploadStatus(w http.ResponseWriter, r *http.Request) {
	if id, _, ok := s.upload(w, r); ok {
		s.session(w, id, http.StatusNoContent)
	}
}

func (s *smokeRegistry) startUpload(w http.ResponseWriter, r *http.Request) {
	if mount := r.URL.Query().Get("mount"); mount != "" && r.URL.Query().Get("from") == smokeMountSource && s.blobs[mount] != nil {
		w.Header().Set("Location", s.URL+smokeRepository+"/blobs/"+mount)
		w.WriteHeader(http.StatusCreated)
		return
	}
	id := fmt.Sprintf("session-%d", len(s.uploads)+1)
	s.uploads[id] = []byte{}
	s.session(w, id, http.StatusAccepted)
}

func (s *smokeRegistry) appendUpload(w http.ResponseWriter, r *http.Request) {
	id, content, ok := s.upload(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.uploads[id] = append(content, body...)
	s.session(w, id, http.StatusAccepted)
}

func (s *smokeRegistry) finishUpload(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("digest")
	id, content, ok := s.upload(w, r)
	if !ok {
		return
	}
	delete(s.uploads, id)
	body, err := io.ReadAll(r.Body)
	content = append(content, body...)
	if err != nil || ociDigest(content) != target {
		http.Error(w, "bad digest", http.StatusBadRequest)
		return
	}
	s.blobs[target] = content
	w.Header().Set("Location", s.URL+smokeRepository+"/blobs/"+target)
	w.Header().Set("Docker-Content-Digest", target)
	w.WriteHeader(http.StatusCreated)
}

func (s *smokeRegistry) blob(w http.ResponseWriter, r *http.Request) {
	content, exists := s.blobs[r.PathValue("digest")]
	if !exists {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Docker-Content-Digest", r.PathValue("digest"))
	_, _ = w.Write(content)
}

func (s *smokeRegistry) putManifest(w http.ResponseWriter, r *http.Request) {
	content, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.manifests[r.PathValue("reference")] = content
	w.Header().Set("Docker-Content-Digest", ociDigest(content))
	w.WriteHeader(http.StatusCreated)
}

func (s *smokeRegistry) manifest(w http.ResponseWriter, r *http.Request) {
	content, exists := s.manifests[r.PathValue("reference")]
	if !exists {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", smokeManifest)
	_, _ = w.Write(content)
}

// TestSmoke pushes and pulls an image and exchanges a GitHub token through the public handler
// over real connections. Only the OIDC issuer, the registry and GitHub are local stand-ins.
func TestSmoke(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuer, registry := smokeIssuer(t, key), newSmokeRegistry(t)
	policy := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(policy, []byte(strings.ReplaceAll(`apiVersion: forge/v1
issuers:
  - {id: smoke-oci, issuer: ISSUER, audiences: [oci-gateway], usages: [oci]}
  - {id: smoke-sts, issuer: ISSUER, audiences: [forge-github], usages: [sts]}
principals:
  - {id: write-main, issuer: smoke-oci, condition: "claims.iss == 'ISSUER' && claims.build_branch == 'main'"}
  - {id: read-any, issuer: smoke-oci, condition: "claims.iss == 'ISSUER'"}
  - {id: github-main, issuer: smoke-sts, condition: "claims.build_branch == 'main'"}
grants:
  - principal: write-main
    oci: {repositories: ['sphr2k/*'], actions: [pull, push]}
  - principal: read-any
    oci: {repositories: ['sphr2k/*'], actions: [pull]}
  - principal: github-main
    github:
      scope: {owner: sphr2k, repositories: {selection: all}}
      permissions: {repository: {contents: read}}
`, "ISSUER", issuer)), 0o600); err != nil {
		t.Fatal(err)
	}
	auth, err := NewAuth(t.Context(), policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GHCR_USERNAME", "smoke")
	t.Setenv("GHCR_PAT", "smoke-secret")
	t.Setenv("UPSTREAM_REGISTRY", registry.Listener.Addr().String())
	upstream, err := NewUpstream()
	if err != nil {
		t.Fatal(err)
	}
	// The client trusts the certificate of the test registry.
	upstream.client = registry.Client().Transport
	log := slog.New(slog.DiscardHandler)
	gateway := httptest.NewUnstartedServer(nil)
	gateway.Config.Handler = NewHTTPHandler(auth, upstream, NewSTSHandler(auth, &fakeIssuer{}, 1, log), "http://"+gateway.Listener.Addr().String(), log)
	gateway.Start()
	defer gateway.Close()

	token := func(audience, branch string) string {
		return signClaims(t, key, map[string]any{
			issuerClaim: issuer, subjectClaim: "pipeline:smoke", audClaim: audience, "build_branch": branch,
			issuedClaim: time.Now().Unix(), expiryClaim: time.Now().Add(5 * time.Minute).Unix(),
		})
	}
	// request authenticates like a registry client, with the identity as password.
	request := func(t *testing.T, method, path, identity string, body []byte, want int) (http.Header, []byte) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, gateway.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if identity != "" {
			r.SetBasicAuth("oidc", identity)
		}
		if strings.Contains(path, "/manifests/") {
			r.Header.Set("Content-Type", smokeManifest)
		}
		response, err := gateway.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		data, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != want {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, response.StatusCode, want, data)
		}
		return response.Header, data
	}
	// location returns the rewritten path, so the client stays on Forge.
	location := func(t *testing.T, header http.Header) string {
		t.Helper()
		value := header.Get("Location")
		if !strings.HasPrefix(value, "/v2/") {
			t.Fatalf("Location %q was not rewritten", value)
		}
		return value
	}
	writer, reader := token("oci-gateway", "main"), token("oci-gateway", "feature")

	for _, tc := range []struct {
		name, method, path, identity string
		want                         int
	}{
		{"no credentials", http.MethodGet, "/v2/", "", http.StatusUnauthorized},
		{"bad JWT", http.MethodGet, "/v2/", "not-a-token", http.StatusUnauthorized},
		{"registry root", http.MethodGet, "/v2/", writer, http.StatusOK},
		{"reader cannot push", http.MethodPost, smokeRepository + "/blobs/uploads/", reader, http.StatusForbidden},
		{"reader cannot inspect an upload", http.MethodGet, smokeRepository + "/blobs/uploads/session-1", reader, http.StatusForbidden},
		{"other repository", http.MethodGet, "/v2/another/repo/manifests/latest", writer, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) { request(t, tc.method, tc.path, tc.identity, nil, tc.want) })
	}

	blob := bytes.Repeat([]byte("oci-gateway-smoke-payload"), 10000)
	digest := ociDigest(blob)
	t.Run("push and pull a blob", func(t *testing.T) {
		header, _ := request(t, http.MethodPost, smokeRepository+"/blobs/uploads/", writer, nil, http.StatusAccepted)
		header, _ = request(t, http.MethodPatch, location(t, header), writer, blob[:1000], http.StatusAccepted)
		// The client lost the connection and asks where to go on.
		header, _ = request(t, http.MethodGet, location(t, header), writer, nil, http.StatusNoContent)
		if header.Get("Range") != "0-999" {
			t.Fatalf("Range %q", header.Get("Range"))
		}
		header, _ = request(t, http.MethodPatch, location(t, header), writer, blob[1000:], http.StatusAccepted)
		header, _ = request(t, http.MethodPut, location(t, header)+"&digest="+digest, writer, nil, http.StatusCreated)
		if _, data := request(t, http.MethodGet, location(t, header), writer, nil, http.StatusOK); !bytes.Equal(data, blob) {
			t.Fatal("the blob changed")
		}
	})
	t.Run("mount a blob", func(t *testing.T) {
		uploads := smokeRepository + "/blobs/uploads/?mount=" + digest + "&from="
		request(t, http.MethodPost, uploads+smokeMountSource, writer, nil, http.StatusCreated)
		request(t, http.MethodPost, uploads+"another/repo", writer, nil, http.StatusForbidden)
	})
	t.Run("push and pull a manifest", func(t *testing.T) {
		manifest := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","size":0,"digest":%q},"layers":[]}`, smokeManifest, digest)
		request(t, http.MethodPut, smokeRepository+"/manifests/smoke", writer, manifest, http.StatusCreated)
		if _, data := request(t, http.MethodGet, smokeRepository+"/manifests/smoke", reader, nil, http.StatusOK); !bytes.Equal(data, manifest) {
			t.Fatal("the manifest changed")
		}
		request(t, http.MethodGet, smokeRepository+"/referrers/"+digest, writer, nil, http.StatusOK)
	})
	t.Run("exchange a GitHub token", func(t *testing.T) {
		for identity, want := range map[string]int{
			token("forge-github", "main"):    http.StatusOK,
			token("forge-github", "feature"): http.StatusForbidden,
			writer:                           http.StatusUnauthorized,
		} {
			r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, gateway.URL+testGitHubPath, strings.NewReader(
				`{"scope":{"owner":"sphr2k","repositories":{"selection":"selected","names":["test"]}},"permissions":{"repository":{"contents":"read"}}}`))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Authorization", "Bearer "+identity)
			r.Header.Set("Content-Type", "application/json")
			response, err := gateway.Client().Do(r)
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || response.StatusCode != want || strings.Contains(string(data), "test-token-") != (want == http.StatusOK) {
				t.Fatalf("status %d, want %d: %s, %v", response.StatusCode, want, data, err)
			}
		}
	})
}
