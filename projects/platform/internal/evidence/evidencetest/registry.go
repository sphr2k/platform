// Package evidencetest serves the published evidence of one Kairos edge image
// without a network.
package evidencetest

import (
	"bytes"
	"embed"
	"encoding/json"
	"io"
	"net/http"
	"path"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	"github.com/sigstore/sigstore-go/pkg/root"
)

// Ref is approved with sequence 2.
const (
	Ref = "ghcr.io/sphr2k/platform/kairos-edge@" + id
	id  = "sha256:93702e390236e915c3072f6c4deea10fbda0ccb3d224ef469c23b5cd5020039f"
)

//go:embed testdata
var files embed.FS

func File(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := files.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Trust is the GitHub trust root that was current when the image was approved.
func Trust(t *testing.T) root.TrustedMaterial {
	t.Helper()
	r, err := root.NewTrustedRootFromJSON(File(t, "trusted-root.json"))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Registry answers like GHCR: no referrers API, but a referrers tag.
type Registry struct {
	Content   map[string][]byte // manifests and blobs by digest
	Referrers []byte
	Status    int // answers every request with this code if set
}

func New(t *testing.T) *Registry {
	r := &Registry{Content: map[string][]byte{}, Referrers: File(t, "referrers.json")}
	for _, name := range []string{"index.json", "build-manifest.json", "build-bundle.json", "approval-manifest.json", "approval-bundle.json"} {
		r.Put(File(t, name))
	}
	return r
}

func (r *Registry) Put(content []byte) string {
	d := digest.FromBytes(content).String()
	r.Content[d] = content
	return d
}

func (r *Registry) RoundTrip(request *http.Request) (*http.Response, error) {
	name := path.Base(request.URL.Path)
	body, status := r.Content[name], http.StatusOK
	if name == strings.Replace(id, ":", "-", 1) {
		body = r.Referrers
	}
	if strings.Contains(request.URL.Path, "/referrers/") {
		body = nil
	}
	if body == nil {
		body, status = []byte(`{"errors":[{"code":"MANIFEST_UNKNOWN"}]}`), http.StatusNotFound
	}
	if r.Status != 0 {
		status = r.Status
	}
	var typed struct{ MediaType string }
	header := http.Header{"Content-Type": {"application/octet-stream"}}
	if json.Unmarshal(body, &typed) == nil && typed.MediaType != "" {
		header.Set("Content-Type", typed.MediaType)
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: request}, nil
}
