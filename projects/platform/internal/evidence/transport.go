package evidence

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
)

const maxEvidenceBytes = 16 << 20
const maxEvidenceItems = 128

// responses contains only registry responses consumed by the verifier, never
// request headers, token endpoints, redirect URLs or registry credentials.
type responses map[string]recorded
type recorded struct {
	Status int         `json:"status"`
	Header http.Header `json:"header"`
	Body   []byte      `json:"body"`
}

type evidenceTransport struct {
	mu        sync.Mutex
	base      http.RoundTripper
	offline   bool
	responses responses
	bytes     int
}

func newEvidenceTransport(base http.RoundTripper, evidence responses, offline bool) *evidenceTransport {
	if base == nil {
		base = http.DefaultTransport
	}
	t := &evidenceTransport{base: base, offline: offline, responses: make(responses)}
	for key, item := range evidence {
		if len(t.responses) >= maxEvidenceItems || t.bytes+len(item.Body) > maxEvidenceBytes {
			break
		}
		t.responses[key] = recorded{Status: item.Status, Header: proofHeaders(item.Header), Body: bytes.Clone(item.Body)}
		t.bytes += len(item.Body)
	}
	return t
}

func proofHeaders(input http.Header) http.Header {
	result := make(http.Header)
	for _, key := range []string{"Content-Type", "Content-Length", "Content-Encoding", "Docker-Content-Digest", "Docker-Distribution-Api-Version"} {
		if value := input.Get(key); value != "" {
			result.Set(key, value)
		}
	}
	return result
}

func (t *evidenceTransport) snapshot() responses {
	t.mu.Lock()
	defer t.mu.Unlock()
	result := make(responses, len(t.responses))
	for key, value := range t.responses {
		result[key] = recorded{Status: value.Status, Header: value.Header.Clone(), Body: bytes.Clone(value.Body)}
	}
	return result
}

func (t *evidenceTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return t.roundTrip(request, t.base)
}

func (t *evidenceTransport) roundTrip(request *http.Request, base http.RoundTripper) (*http.Response, error) {
	// Local proof replay has no registry authentication handshake. This ping
	// supplies no artifact evidence and cannot satisfy any cryptographic check.
	if t.offline && request.URL.Path == "/v2/" {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody, Request: request}, nil
	}
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(request.URL.String()+"\x00"+request.Header.Get("Accept"))))
	t.mu.Lock()
	proof, exists := t.responses[key]
	t.mu.Unlock()
	if exists {
		body := proof.Body
		if request.Method == http.MethodHead {
			body = nil
		}
		return &http.Response{StatusCode: proof.Status, Header: proof.Header.Clone(), Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(proof.Body)), Request: request}, nil
	}
	if t.offline {
		return nil, fmt.Errorf("local registry evidence unavailable for %s %s%s", request.Method, request.URL.Host, request.URL.Path)
	}

	path := request.URL.Path
	artifactPath := strings.HasPrefix(path, "/v2/") && (strings.Contains(path, "/manifests/") || strings.Contains(path, "/blobs/") || strings.Contains(path, "/referrers/"))
	// OAuth realms are configurable. Never retain a token exchange merely
	// because its realm happens to resemble a registry artifact route.
	if request.URL.User != nil || strings.HasPrefix(request.Header.Get("Authorization"), "Basic ") {
		artifactPath = false
	}
	for key := range request.URL.Query() {
		if key != "artifactType" {
			artifactPath = false
		}
	}
	if request.Method != http.MethodGet || !artifactPath {
		return base.RoundTrip(request)
	}
	// Follow blob redirects here so only the original registry request key and
	// final data are retained, not ephemeral signed CDN locations or tokens.
	client := &http.Client{Transport: base}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusNotFound {
		return response, nil
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxEvidenceBytes+1))
	closeErr := response.Body.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(data) > maxEvidenceBytes {
		return nil, errors.New("registry evidence exceeds cache limit")
	}
	response.Body = io.NopCloser(bytes.NewReader(data))
	response.ContentLength = int64(len(data))
	t.mu.Lock()
	if _, ok := t.responses[key]; !ok && len(t.responses) < maxEvidenceItems && t.bytes+len(data) <= maxEvidenceBytes {
		t.responses[key] = recorded{Status: response.StatusCode, Header: proofHeaders(response.Header), Body: data}
		t.bytes += len(data)
	}
	t.mu.Unlock()
	return response, nil
}
