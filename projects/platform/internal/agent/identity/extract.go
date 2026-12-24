package identity

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"path"

	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"google.golang.org/grpc/metadata"
)

const maxFile = 256 << 20

// Extract copies one regular file of a resolved image to out. It reads the layers
// from the local content store, so nothing the container changed can show up.
// Discard out when it returns an error: a layer's digest is known only at its end.
func (c Containerd) Extract(ctx context.Context, img Image, file string, out io.Writer) error {
	conn, err := c.dial()
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(metadata.NewOutgoingContext(ctx, metadata.Pairs("containerd-namespace", "k8s.io")))
	defer cancel()
	return extract(img.layers, file, out, func(digest string) (io.Reader, error) { return open(ctx, conn, digest) })
}

func extract(layers []v1.Descriptor, file string, out io.Writer, read func(string) (io.Reader, error)) error {
	// The topmost layer that contains the file wins.
	for i := len(layers) - 1; i >= 0; i-- {
		digest := layers[i].Digest.String()
		if !digestPattern.MatchString(digest) {
			return mismatch
		}
		if layers[i].MediaType != v1.MediaTypeImageLayerGzip {
			return fmt.Errorf("unsupported layer type %q", layers[i].MediaType)
		}
		blob, err := read(digest)
		if err != nil {
			return err
		}
		hash := sha256.New()
		raw := io.TeeReader(blob, hash)
		found, err := extractLayer(raw, file, out)
		if err != nil {
			return err
		}
		if _, err = io.Copy(io.Discard, raw); err != nil {
			return err
		}
		if fmt.Sprintf("sha256:%x", hash.Sum(nil)) != digest {
			return mismatch
		}
		if found {
			return nil
		}
	}
	return fmt.Errorf("image has no file %s", file)
}

func extractLayer(raw io.Reader, file string, out io.Writer) (bool, error) {
	unzipped, err := gzip.NewReader(raw)
	if err != nil {
		return false, err
	}
	archive := tar.NewReader(unzipped)
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if path.Clean("/"+header.Name) != file {
			continue
		}
		if header.Typeflag != tar.TypeReg || header.Size > maxFile {
			return false, fmt.Errorf("%s is not a regular file of acceptable size", file)
		}
		_, err = io.Copy(out, archive)
		return err == nil, err
	}
}
