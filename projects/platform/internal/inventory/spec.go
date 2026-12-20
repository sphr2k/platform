// Package inventory defines the shared single-cluster contract used by GitOps and bootstrap.
package inventory

import (
	"errors"
	"regexp"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/secretref"
)

type Distribution struct{ Distribution, Version string }
type Window struct {
	Timezone     string
	ControlPlane string `yaml:"controlPlane"`
	Worker       string
}
type Updates struct {
	Enabled             bool
	SetupWithoutRestore bool   `yaml:"setupWithoutRestore"`
	Window              Window `yaml:"maintenanceWindow"`
}
type Platform struct {
	OS         Distribution `yaml:"os"`
	Kubernetes Distribution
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

var minor = regexp.MustCompile(`^[1-9][0-9]*\.[0-9]+$`)

func (s Spec) Validate() error {
	p, c := s.Platform, s.Cluster
	bad := errors.New("invalid platform or cluster: expected one Kairos/k3s cluster with minor versions and distinct maintenance windows")
	if p == nil || c == nil || c.Name == "" || c.Context == "" || c.API == "" || c.GitOps.Repository == "" || c.GitOps.Revision == "" || p.OS.Distribution != "kairos" || p.Kubernetes.Distribution != "k3s" || !minor.MatchString(p.OS.Version) || !minor.MatchString(p.Kubernetes.Version) {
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
	return nil
}
func (w Window) Contains(now time.Time, server bool) bool {
	z, e := time.LoadLocation(w.Timezone)
	if e != nil {
		return false
	}
	start := w.Worker
	if server {
		start = w.ControlPlane
	}
	tm, e := time.Parse("15:04", start)
	if e != nil {
		return false
	}
	local := now.In(z)
	mins := (local.Hour()-tm.Hour())*60 + local.Minute() - tm.Minute()
	return mins >= 0 && mins < 60
}
