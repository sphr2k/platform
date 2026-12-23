package identity

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"testing"

	"github.com/opencontainers/go-digest"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
)

func TestExtract(t *testing.T) {
	blobs := map[string][]byte{}
	layer := func(name, body string) v1.Descriptor {
		var buf bytes.Buffer
		zipped := gzip.NewWriter(&buf)
		archive := tar.NewWriter(zipped)
		if err := archive.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0555, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		if err := zipped.Close(); err != nil {
			t.Fatal(err)
		}
		d := digest.FromBytes(buf.Bytes())
		blobs[d.String()] = buf.Bytes()
		return v1.Descriptor{MediaType: v1.MediaTypeImageLayerGzip, Digest: d}
	}
	read := func(key string) (io.Reader, error) { return bytes.NewReader(blobs[key]), nil }
	const file = "/ko-app/platform-agent"
	old, current, other := layer(file, "old"), layer("ko-app/platform-agent", "current"), layer("/etc/passwd", "x")

	var out bytes.Buffer
	if err := extract([]v1.Descriptor{old, current, other}, file, &out, read); err != nil || out.String() != "current" {
		t.Fatalf("%q, %v", out.String(), err)
	}
	if extract([]v1.Descriptor{other}, file, io.Discard, read) == nil {
		t.Fatal("missing file accepted")
	}
	blobs[current.Digest.String()] = blobs[old.Digest.String()]
	if extract([]v1.Descriptor{current}, file, io.Discard, read) == nil {
		t.Fatal("layer with a wrong digest accepted")
	}
}
