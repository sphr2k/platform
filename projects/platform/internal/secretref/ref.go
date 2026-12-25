// Package secretref separates typed declarations from the lookup of values.
package secretref

import (
	"errors"
	"fmt"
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

// Lookup finds the value of a key, normally in the environment that fnox sets.
type Lookup func(key string) (string, bool)

// MissingError names a value that is not available.
type MissingError struct{ Key string }

func (e MissingError) Error() string { return fmt.Sprintf("%s is not set", e.Key) }

func (p Providers) Resolve(v Value, lookup Lookup) ([]byte, error) {
	if err := p.Check(v); err != nil {
		return nil, err
	}
	value, ok := lookup(v.Ref.Key)
	if !ok || value == "" {
		return nil, MissingError{v.Ref.Key}
	}
	return []byte(value), nil
}
