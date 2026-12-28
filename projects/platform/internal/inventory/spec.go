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

// Kubernetes is the release of k3s and what its servers share.
type Kubernetes struct {
	Image       `yaml:",inline"`
	ServerToken secretref.Value `yaml:"serverToken"`
	AgentToken  secretref.Value `yaml:"agentToken"`
	Issuer      secretref.Value `yaml:"oidcIssuer"`
	Client      secretref.Value `yaml:"oidcClientID"`
}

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

// DockerHub is the login for registries that do not serve anonymous clients, such as dhi.io.
type DockerHub struct{ Username, Token secretref.Value }
type Window struct {
	Timezone string
	// Nodes is one time for all of them. Kured restarts them one after the other.
	Nodes string
	// Edge is empty without an edge.
	Edge string
}
type Updates struct {
	Enabled bool
	Window  Window `yaml:"maintenanceWindow"`
}
type Platform struct {
	OS         Distribution `yaml:"os"`
	Kubernetes Kubernetes
	Datastore  *Datastore
	DockerHub  *DockerHub `yaml:"dockerHub"`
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
	Domain          string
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
	bad := errors.New("invalid platform or cluster: expected one k3s cluster on openSUSE Leap with a maintenance window")
	if p == nil || c == nil || c.Name == "" || c.Context == "" || c.API == "" || c.GitOps.Repository == "" || c.GitOps.Revision == "" || p.OS.Distribution != "leap" || p.Kubernetes.Distribution != "k3s" || !minor.MatchString(p.OS.Version) || p.KubernetesMinor() == "" {
		return bad
	}
	return p.Updates.Window.Validate()
}

func (w Window) Validate() error {
	bad := errors.New("invalid timezone or maintenance window")
	if w.Timezone == "" {
		return bad
	}
	if _, err := time.LoadLocation(w.Timezone); err != nil {
		return bad
	}
	if start, err := time.Parse("15:04", w.Nodes); err != nil || start.Format("15:04") != w.Nodes {
		return bad
	}
	if _, err := time.Parse("15:04", w.Edge); w.Edge != "" && err != nil {
		return bad
	}
	return nil
}

// Start is the time at which a host with this role looks for updates.
func (w Window) Start(role string) string {
	if role == "edge" {
		return w.Edge
	}
	return w.Nodes
}
