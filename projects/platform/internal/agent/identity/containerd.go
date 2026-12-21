// Package identity resolves the image selected by the k3s CRI plugin at hook time.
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
	"google.golang.org/grpc/metadata"
	"oras.land/oras-go/v2/registry"
)

const extension = "io.cri-containerd.container.metadata"

var digestPattern = regexp.MustCompile("^sha256:[a-f0-9]{64}$")
var mismatch = errors.New("container image identity mismatch")

type Image struct{ Repository, Digest, ConfigDigest string }

// Resolve requires the container ID supplied by the runtime. Never select the
// first alias returned by CRI ImageStatus or accept pod annotations as identity.
func Resolve(ctx context.Context, conn grpc.ClientConnInterface, id string) (Image, error) {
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
	client := content.NewContentClient(conn)
	err = bind(digest, config, runtime.GOARCH, func(key string) ([]byte, error) {
		stream, err := client.Read(ctx, &content.ReadContentRequest{Digest: key})
		if err != nil {
			return nil, err
		}
		var data []byte
		for {
			part, e := stream.Recv()
			if errors.Is(e, io.EOF) {
				return data, nil
			}
			if e != nil {
				return nil, e
			}
			if part.GetOffset() != int64(len(data)) || len(data)+len(part.GetData()) > 8<<20 {
				return nil, mismatch
			}
			data = append(data, part.GetData()...)
		}
	})
	if err != nil {
		return Image{}, err
	}
	return Image{Repository: source.Registry + "/" + source.Repository, Digest: digest, ConfigDigest: config}, nil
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
// insufficient even if its new target carries a valid signature.
func bind(root, config, arch string, read func(string) ([]byte, error)) error {
	for depth := 0; depth < 2; depth++ {
		if !digestPattern.MatchString(root) || !digestPattern.MatchString(config) {
			return mismatch
		}
		data, err := read(root)
		if err != nil {
			return err
		}
		if fmt.Sprintf("sha256:%x", sha256.Sum256(data)) != root {
			return mismatch
		}
		var doc struct {
			SchemaVersion int
			Config        v1.Descriptor
			Manifests     []v1.Descriptor
		}
		if json.Unmarshal(data, &doc) != nil || doc.SchemaVersion != 2 {
			return mismatch
		}
		if len(doc.Manifests) == 0 {
			if doc.Config.Digest.String() != config {
				return mismatch
			}
			return nil
		}
		if doc.Config.Digest != "" {
			return mismatch
		}
		var selected string
		for _, m := range doc.Manifests {
			if m.Platform != nil && m.Platform.OS == "linux" && m.Platform.Architecture == arch {
				if selected != "" {
					return mismatch
				}
				selected = m.Digest.String()
			}
		}
		root = selected
	}
	return mismatch
}
