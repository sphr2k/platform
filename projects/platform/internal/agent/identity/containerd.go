// Package identity finds out which image a container was created from, using
// only state on the host.
package identity

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"runtime"
	"strings"

	containers "github.com/containerd/containerd/api/services/containers/v1"
	content "github.com/containerd/containerd/api/services/content/v1"
	images "github.com/containerd/containerd/api/services/images/v1"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"oras.land/oras-go/v2/registry"
)

const maxManifest = 8 << 20

const extension = "io.cri-containerd.container.metadata"

var digestPattern = regexp.MustCompile("^sha256:[a-f0-9]{64}$")
var mismatch = errors.New("container image identity mismatch")

type Image struct {
	Repository, Digest, ConfigDigest string

	// layers of the platform manifest that Resolve bound to Digest.
	layers []v1.Descriptor
}

// Containerd resolves containers that the CRI plugin created.
type Containerd struct{ Socket string }

func (c Containerd) dial() (*grpc.ClientConn, error) {
	return grpc.NewClient("unix://"+c.Socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
}

// Resolve requires the container ID supplied by the runtime. Never select the
// first alias returned by CRI ImageStatus or accept pod annotations as identity.
func (c Containerd) Resolve(ctx context.Context, id string) (Image, error) {
	conn, err := c.dial()
	if err != nil {
		return Image{}, err
	}
	defer conn.Close()
	return resolve(ctx, conn, id)
}

func resolve(ctx context.Context, conn grpc.ClientConnInterface, id string) (Image, error) {
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("containerd-namespace", "k8s.io"))
	result, err := containers.NewContainersClient(conn).Get(ctx, &containers.GetContainerRequest{ID: id})
	if err != nil {
		return Image{}, err
	}
	c := result.GetContainer()
	target, err := images.NewImagesClient(conn).Get(ctx, &images.GetImageRequest{Name: c.GetImage()})
	if err != nil {
		return Image{}, err
	}
	digest := target.GetImage().GetTarget().GetDigest()
	source, config, err := record(c, id, digest)
	if err != nil {
		return Image{}, err
	}
	if !digestPattern.MatchString(digest) || (strings.Contains(c.GetImage(), "@") && source.Reference != digest) {
		return Image{}, mismatch
	}
	layers, err := bind(digest, config, runtime.GOARCH, func(key string) ([]byte, error) {
		blob, err := open(ctx, conn, key)
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(blob, maxManifest+1))
		if err != nil {
			return nil, err
		}
		if len(data) > maxManifest {
			return nil, mismatch
		}
		return data, nil
	})
	if err != nil {
		return Image{}, err
	}
	return Image{Repository: source.Registry + "/" + source.Repository, Digest: digest, ConfigDigest: config, layers: layers}, nil
}

// blob streams one object from the containerd content store.
type blob struct {
	stream content.Content_ReadClient
	offset int64
	rest   []byte
}

func open(ctx context.Context, conn grpc.ClientConnInterface, digest string) (*blob, error) {
	stream, err := content.NewContentClient(conn).Read(ctx, &content.ReadContentRequest{Digest: digest})
	if err != nil {
		return nil, err
	}
	return &blob{stream: stream}, nil
}

func (b *blob) Read(p []byte) (int, error) {
	for len(b.rest) == 0 {
		part, err := b.stream.Recv()
		if err != nil {
			return 0, err
		}
		if part.GetOffset() != b.offset {
			return 0, mismatch
		}
		b.rest = part.GetData()
		b.offset += int64(len(b.rest))
	}
	n := copy(p, b.rest)
	b.rest = b.rest[n:]
	return n, nil
}

func record(c *containers.Container, id, root string) (registry.Reference, string, error) {
	var raw struct {
		Version  string
		Metadata struct {
			ID, ImageRef string
			Config       struct {
				Image struct {
					Image     string
					Requested string `json:"user_specified_image"`
				}
			}
		}
	}
	ext := c.GetExtensions()[extension]
	ref, err := registry.ParseReference(c.GetImage())
	if err != nil || id == "" || c.GetID() != id || c.GetLabels()["io.cri-containerd.kind"] != "container" ||
		ext.GetTypeUrl() != "github.com/containerd/cri/pkg/store/container/Metadata" ||
		json.Unmarshal(ext.GetValue(), &raw) != nil || raw.Version != "v1" || raw.Metadata.ID != id ||
		!digestPattern.MatchString(raw.Metadata.ImageRef) {
		return registry.Reference{}, "", mismatch
	}
	// kubelet sends the resolved config hash plus the original pull reference.
	image := raw.Metadata.Config.Image
	if image.Image != c.GetImage() && (image.Image != raw.Metadata.ImageRef || image.Requested == "") {
		return registry.Reference{}, "", mismatch
	}
	if image.Requested != "" {
		requested, e := name.ParseReference(image.Requested)
		actual, a := name.ParseReference(c.GetImage())
		if e != nil || a != nil || requested.Context().Name() != actual.Context().Name() {
			return registry.Reference{}, "", mismatch
		}
		// CRI can return a cached tag for a digest-pinned pull. Only accept
		// that alias when the same repository resolves to the requested root.
		if requested.Name() != actual.Name() && (!digestPattern.MatchString(root) || requested.Identifier() != root) {
			return registry.Reference{}, "", mismatch
		}
	}
	return ref, raw.Metadata.ImageRef, nil
}

// Verify index -> platform manifest -> immutable CRI config. A moved tag is
// insufficient even if its new target carries a valid signature. It returns the
// layers of the platform manifest.
func bind(root, config, arch string, read func(string) ([]byte, error)) ([]v1.Descriptor, error) {
	for depth := 0; depth < 2; depth++ {
		if !digestPattern.MatchString(root) || !digestPattern.MatchString(config) {
			return nil, mismatch
		}
		data, err := read(root)
		if err != nil {
			return nil, err
		}
		if fmt.Sprintf("sha256:%x", sha256.Sum256(data)) != root {
			return nil, mismatch
		}
		var doc struct {
			SchemaVersion int
			Config        v1.Descriptor
			Layers        []v1.Descriptor
			Manifests     []v1.Descriptor
		}
		if json.Unmarshal(data, &doc) != nil || doc.SchemaVersion != 2 {
			return nil, mismatch
		}
		if len(doc.Manifests) == 0 {
			if doc.Config.Digest.String() != config {
				return nil, mismatch
			}
			return doc.Layers, nil
		}
		if doc.Config.Digest != "" {
			return nil, mismatch
		}
		var selected string
		for _, m := range doc.Manifests {
			if m.Platform != nil && m.Platform.OS == "linux" && m.Platform.Architecture == arch {
				if selected != "" {
					return nil, mismatch
				}
				selected = m.Digest.String()
			}
		}
		root = selected
	}
	return nil, mismatch
}
