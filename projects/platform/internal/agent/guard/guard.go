// Package guard decides on the host whether a container may start.
package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/syslog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/agent/identity"
	"github.com/sphr2k/platform/projects/platform/internal/agent/verify"
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
)

// Resolver finds the image of a container that the runtime is about to start.
type Resolver interface {
	Resolve(ctx context.Context, id string) (identity.Image, error)
}

// Guard is ImageGuard on one kind of host.
type Guard struct {
	// Dir holds the active policy, trust roots and cached evidence.
	Dir string
	// Failure is an optional file for the last failure since boot.
	Failure string
	// Registries is an optional file with the logins for pulls. They also serve to read signatures.
	Registries string
	Resolver   Resolver
}

// Decision is the result for one image.
type Decision struct {
	Image  identity.Image
	Policy string
	// Decision is verified or exception.
	Decision string
}

func (g Guard) PolicyPath() string { return filepath.Join(g.Dir, "imageguard.json") }

// Policy loads the active policy.
func (g Guard) Policy() (imageguard.Snapshot, error) {
	snapshot, err := imageguard.Load(g.PolicyPath())
	if err != nil {
		return snapshot, fmt.Errorf("no valid ImageGuard policy: %w", err)
	}
	return snapshot, nil
}

// Apply reads a complete policy as JSON and makes it the active one.
func (g Guard) Apply(in io.Reader) (imageguard.Snapshot, error) {
	var spec imageguard.Spec
	if err := imageguard.Decode(in, &spec); err != nil {
		return imageguard.Snapshot{}, err
	}
	snapshot, err := imageguard.New(spec, 0)
	if err != nil {
		return snapshot, err
	}
	if err = os.MkdirAll(g.Dir, 0700); err != nil {
		return snapshot, err
	}
	return snapshot, snapshot.Store(g.PolicyPath())
}

// Check verifies an image against the policy and prefers the cached evidence.
func (g Guard) Check(ctx context.Context, snapshot imageguard.Snapshot, img identity.Image) (string, error) {
	policy, err := imageguard.Compile(snapshot.Spec)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	verifier, err := verify.New(filepath.Join(g.Dir, "trust"), g.Registries)
	if err != nil {
		return "", err
	}
	return verifier.CheckCached(ctx, policy, img.Repository, img.Digest)
}

// Audit resolves a container and checks its image. The returned image is set
// if only the check failed.
func (g Guard) Audit(ctx context.Context, id string, snapshot imageguard.Snapshot) (Decision, error) {
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	img, err := g.Resolver.Resolve(short, id)
	if err != nil {
		return Decision{}, fmt.Errorf("resolve image: %w", err)
	}
	decision, err := g.Check(ctx, snapshot, img)
	return Decision{Image: img, Policy: snapshot.Digest, Decision: decision}, err
}

var containerID = regexp.MustCompile("^[0-9a-f]{64}$")

func hookID(input io.Reader) (string, error) {
	var state struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	err := json.NewDecoder(io.LimitReader(input, 1<<20)).Decode(&state)
	// The OCI specification demands creating here, but crun reports created.
	if err != nil || !containerID.MatchString(state.ID) || state.Status != "creating" && state.Status != "created" {
		return "", errors.New("invalid OCI createRuntime state")
	}
	return state.ID, nil
}

// Hook reads the OCI state of a container and returns an error if it must not
// start. It logs every decision to syslog.
func (g Guard) Hook(state io.Reader) error {
	id, err := hookID(state)
	snapshot, policyErr := g.Policy()
	image := "unknown"
	if policyErr != nil {
		err = policyErr
	} else if err == nil {
		var d Decision
		d, err = g.Audit(context.Background(), id, snapshot)
		if d.Image.Digest != "" {
			image = d.Image.Repository + "@" + d.Image.Digest
		}
	}
	result := "allowed"
	if err != nil {
		err = errors.New(reason(err))
		result = "verification-failed reason=" + err.Error()
		if g.Failure != "" {
			// Keep only bounded, non-secret context from this boot.
			_ = os.WriteFile(g.Failure, fmt.Appendf(nil, "%s container=%s generation=%d verification-failed", time.Now().UTC().Format(time.RFC3339), id, snapshot.Generation), 0600)
		}
	}
	if writer, e := syslog.New(syslog.LOG_NOTICE|syslog.LOG_DAEMON, "imageguard"); e == nil {
		_ = writer.Notice(fmt.Sprintf("container=%s image=%s mode=%s policy=%s result=%s", id, image, snapshot.Spec.Mode, snapshot.Digest, result))
		_ = writer.Close()
	}
	if snapshot.Spec.Mode == "audit" {
		return nil
	}
	return err
}

var urlQuery = regexp.MustCompile(`\?[^\s"']+`)

// reason makes an error fit for one log line. Registries redirect downloads to
// signed URLs, so it removes their query.
func reason(err error) string {
	text := urlQuery.ReplaceAllString(strings.Join(strings.Fields(err.Error()), " "), "")
	return strings.ToValidUTF8(text[:min(len(text), 1000)], "")
}
