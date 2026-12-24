package identity

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/registry"
)

// Podman resolves containers from the files of containers/storage, because
// podman inspect waits for a lock that Podman holds while the hook runs. The
// layout belongs to the Podman version in the host image (checked with 5.4.2).
type Podman struct{ Root string }

// Resolve finds the image that Podman recorded for the container.
func (p Podman) Resolve(_ context.Context, id string) (Image, error) {
	// Podman keeps containers started with --rm in the second file.
	for _, name := range []string{"containers.json", "volatile-containers.json"} {
		var containers []struct{ ID, Image, Metadata string }
		if err := p.read(&containers, "overlay-containers", name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return Image{}, err
		}
		for _, c := range containers {
			if c.ID != id {
				continue
			}
			var recorded struct {
				Name string `json:"image-name"`
				ID   string `json:"image-id"`
			}
			if err := json.Unmarshal([]byte(c.Metadata), &recorded); err != nil {
				return Image{}, err
			}
			if c.Image == "" || recorded.ID != c.Image {
				return Image{}, mismatch
			}
			return p.image(c.Image, recorded.Name)
		}
	}
	return Image{}, errors.New("container not found in Podman storage")
}

// Pull fetches an image and resolves it like a container created from it. It
// runs the podman command: its Go module needs the storage and network
// libraries of the whole engine, and only the command uses the host's own
// registry configuration.
func (p Podman) Pull(ctx context.Context, name string) (Image, error) {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "podman", "pull", "--quiet", "--", name)
	cmd.Stderr = &stderr
	id, err := cmd.Output()
	if err != nil {
		return Image{}, fmt.Errorf("podman pull: %w: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return p.image(strings.TrimSpace(string(id)), name)
}

// image binds a name to a stored image. The digest in the name, or for a tag
// the digest that was pulled, must lead to the manifest the image came from.
func (p Podman) image(id, name string) (Image, error) {
	ref, err := registry.ParseReference(name)
	if err != nil {
		return Image{}, err
	}
	digest := ref.Reference
	if !digestPattern.MatchString(digest) {
		if digest, err = p.pulled(id); err != nil {
			return Image{}, err
		}
	}
	var manifest v1.Manifest
	if err = p.read(&manifest, "overlay-images", id, "manifest"); err != nil {
		return Image{}, err
	}
	config := manifest.Config.Digest.String()
	layers, err := bind(digest, config, runtime.GOARCH, func(key string) ([]byte, error) {
		file := "=" + base64.StdEncoding.EncodeToString([]byte("manifest-"+key))
		return os.ReadFile(filepath.Join(p.Root, "overlay-images", id, file))
	})
	if err != nil {
		return Image{}, err
	}
	return Image{Repository: ref.Registry + "/" + ref.Repository, Digest: digest, ConfigDigest: config, layers: layers}, nil
}

func (p Podman) pulled(id string) (string, error) {
	var images []struct{ ID, Digest string }
	if err := p.read(&images, "overlay-images", "images.json"); err != nil {
		return "", err
	}
	for _, image := range images {
		if image.ID == id {
			return image.Digest, nil
		}
	}
	return "", errors.New("image not found in Podman storage")
}

func (p Podman) read(document any, elem ...string) error {
	data, err := os.ReadFile(filepath.Join(append([]string{p.Root}, elem...)...))
	if err != nil {
		return err
	}
	return json.Unmarshal(data, document)
}
