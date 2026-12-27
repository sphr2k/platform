// Package inventory defines the shared single-cluster contract used by GitOps and bootstrap.
package inventory

import (
	"errors"
	"regexp"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/secretref"
)

type Distribution struct{ Distribution, Version string }

// Image is a distribution whose program comes from an image.
type Image struct{ Distribution, Version, Digest string }

// Datastore keeps the state of the cluster outside k3s. Without it, k3s uses SQLite.
type Datastore struct {
	Image `yaml:",inline"`
	S3    struct {
		Endpoint, Bucket string
		AccessKeyID      secretref.Value `yaml:"accessKeyID"`
		SecretAccessKey  secretref.Value `yaml:"secretAccessKey"`
	} `yaml:"s3"`
	// Peer is the identity that the servers share among themselves.
	Peer struct {
		Certificate secretref.Value
		PrivateKey  secretref.Value `yaml:"privateKey"`
	}
}
type Window struct {
	Timezone     string
	ControlPlane string `yaml:"controlPlane"`
	Worker       string
	// Edge is empty without an edge.
	Edge string
}
type Updates struct {
	Enabled bool
	Window  Window `yaml:"maintenanceWindow"`
}
type Platform struct {
	OS         Distribution `yaml:"os"`
	Kubernetes Image
	Datastore  *Datastore
	Updates    Updates
}
type GitOps struct {
	Repository, Revision string
	Credentials          secretref.Value
}
type ExternalSecrets struct{ Token secretref.Value }
type Cluster struct {
	ExternalSecrets *ExternalSecrets `yaml:"externalSecrets,omitempty"`
	Name, Context   string
	API             string `yaml:"apiServerHost"`
	GitOps          GitOps `yaml:"gitops"`
}
type Spec struct {
	Platform *Platform
	Cluster  *Cluster
}

var (
	minor      = regexp.MustCompile(`^[1-9][0-9]*\.[0-9]+$`)
	k3sVersion = regexp.MustCompile(`^v([1-9][0-9]*\.[0-9]+)\.[0-9]+-k3s[0-9]+$`)
)

// KubernetesMinor is the version for which charts are rendered.
func (p Platform) KubernetesMinor() string {
	if match := k3sVersion.FindStringSubmatch(p.Kubernetes.Version); match != nil {
		return match[1]
	}
	return ""
}

func (s Spec) Validate() error {
	p, c := s.Platform, s.Cluster
	bad := errors.New("invalid platform or cluster: expected one k3s cluster on openSUSE Leap with distinct maintenance windows")
	if p == nil || c == nil || c.Name == "" || c.Context == "" || c.API == "" || c.GitOps.Repository == "" || c.GitOps.Revision == "" || p.OS.Distribution != "leap" || p.Kubernetes.Distribution != "k3s" || !minor.MatchString(p.OS.Version) || p.KubernetesMinor() == "" {
		return bad
	}
	return p.Updates.Window.Validate()
}

func (w Window) Validate() error {
	bad := errors.New("invalid timezone or maintenance windows")
	if w.Timezone == "" {
		return bad
	}
	if _, err := time.LoadLocation(w.Timezone); err != nil {
		return bad
	}
	a, e := time.Parse("15:04", w.ControlPlane)
	b, f := time.Parse("15:04", w.Worker)
	if e != nil || f != nil || a.Format("15:04") != w.ControlPlane || b.Format("15:04") != w.Worker || b.Sub(a) < time.Hour {
		return bad
	}
	if _, err := time.Parse("15:04", w.Edge); w.Edge != "" && err != nil {
		return bad
	}
	return nil
}

// Start is the time at which a host with this role looks for updates.
func (w Window) Start(role string) string {
	switch role {
	case "control-plane":
		return w.ControlPlane
	case "edge":
		return w.Edge
	default:
		return w.Worker
	}
}
