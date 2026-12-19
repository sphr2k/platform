// Package secretref separates typed declarations from command-time lookup.
package secretref

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
)

type Provider struct{ Type, Project, Config string }
type Providers map[string]Provider
type Ref struct{ Provider, Key string }
type Value struct {
	Ref Ref `yaml:"secretRef"`
}

var name = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]*$")
var key = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]*$")
var invalid = errors.New("invalid secret provider or reference")

func (p Providers) Validate() error {
	for id, v := range p {
		if !name.MatchString(id) || v.Type != "doppler" || !name.MatchString(v.Project) || !name.MatchString(v.Config) {
			return invalid
		}
	}
	return nil
}
func (p Providers) Check(v Value) error {
	if _, ok := p[v.Ref.Provider]; !ok || !key.MatchString(v.Ref.Key) {
		return invalid
	}
	return p.Validate()
}

type Lookup func(context.Context, Provider, string) ([]byte, error)

func (p Providers) Resolve(ctx context.Context, v Value, lookup Lookup) ([]byte, error) {
	if err := p.Check(v); err != nil {
		return nil, err
	}
	data, err := lookup(ctx, p[v.Ref.Provider], v.Ref.Key)
	if err != nil || len(data) == 0 {
		return nil, errors.New("secret unavailable: " + v.Ref.Provider + "/" + v.Ref.Key)
	}
	return data, nil
}
func Doppler(ctx context.Context, p Provider, k string) ([]byte, error) {
	return exec.CommandContext(ctx, "doppler", "secrets", "get", k, "--plain", "--project", p.Project, "--config", p.Config).Output()
}
