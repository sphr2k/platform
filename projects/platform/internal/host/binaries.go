package host

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	registry "github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/sphr2k/platform/projects/platform/internal/agent/verify"
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
)

// binary is a program that a node gets from an image of the cluster. The
// manifests pin the image, so host and cluster use the same release.
type binary struct {
	path, manifest, repository, file string
}

var (
	agentProgram = binary{
		path: "/usr/local/bin/platform-agent", manifest: "cluster/platform/15-platform-operator/40-operator.yaml",
		repository: "ghcr.io/sphr2k/platform/platform-agent", file: "/ko-app/platform-agent",
	}
	// The system-upgrade-controller replaces k3s afterwards.
	k3sProgram = binary{
		path: "/usr/local/bin/k3s", manifest: "cluster/platform/50-system-upgrade/30-k3s.yaml",
		repository: "docker.io/rancher/k3s-upgrade", file: "/opt/k3s",
	}
)

const maxProgram = 256 << 20

// release is a pinned image.
type release struct{ repository, version, digest string }

func (b binary) release(root string) (release, error) {
	data, err := os.ReadFile(filepath.Join(root, b.manifest))
	if err != nil {
		return release{}, err
	}
	pattern := regexp.MustCompile(`image: ` + regexp.QuoteMeta(b.repository) + `:([\w.-]+)@(sha256:[a-f0-9]{64})\s`)
	match := pattern.FindSubmatch(data)
	if match == nil {
		return release{}, fmt.Errorf("%s does not pin %s by version and digest", b.manifest, b.repository)
	}
	return release{b.repository, string(match[1]), string(match[2])}, nil
}

// download checks the image against the policy of the cluster and returns the program.
func (b binary) download(ctx context.Context, root, architecture string, r release) ([]byte, error) {
	spec, err := loadPolicy(root)
	if err != nil {
		return nil, err
	}
	policy, err := imageguard.Compile(spec)
	if err != nil {
		return nil, err
	}
	directory, err := os.MkdirTemp("", "platformctl-evidence-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(directory)
	verifier, err := verify.New(directory)
	if err != nil {
		return nil, err
	}
	if _, err := verifier.Check(ctx, policy, r.repository, r.digest); err != nil {
		return nil, fmt.Errorf("verify %s: %w", r.repository, err)
	}
	reference, err := name.NewDigest(r.repository + "@" + r.digest)
	if err != nil {
		return nil, err
	}
	image, err := registry.Image(reference, registry.WithContext(ctx), registry.WithAuth(authn.Anonymous),
		registry.WithPlatform(v1.Platform{OS: "linux", Architecture: architecture}))
	if err != nil {
		return nil, err
	}
	content := mutate.Extract(image)
	defer content.Close()
	return program(content, b.file)
}

func program(content io.Reader, file string) ([]byte, error) {
	archive := tar.NewReader(content)
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("the image has no file %s", file)
		}
		if err != nil {
			return nil, err
		}
		if path.Clean("/"+header.Name) != file {
			continue
		}
		if header.Typeflag != tar.TypeReg || header.Size == 0 || header.Size > maxProgram {
			return nil, fmt.Errorf("%s is not a program of acceptable size", file)
		}
		return io.ReadAll(archive)
	}
}

func (r release) String() string {
	return strings.TrimPrefix(r.repository, "docker.io/") + ":" + r.version
}
