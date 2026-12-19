// Package redact removes secret material from errors, logs, and command output.
package redact

import (
	"fmt"
	"strings"
)

const placeholder = "[redacted]"

// Redactor replaces known secret values with a placeholder.
type Redactor struct {
	secrets []string
}

// New constructs a redactor for the given secret values. Empty strings are ignored.
func New(secrets ...string) *Redactor {
	r := &Redactor{}
	r.Add(secrets...)
	return r
}

// Add registers additional secret values to redact.
func (r *Redactor) Add(secrets ...string) {
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		r.secrets = append(r.secrets, secret)
	}
}

// String replaces every registered secret in s.
func (r *Redactor) String(s string) string {
	if r == nil {
		return s
	}
	out := s
	for _, secret := range r.secrets {
		if secret == "" {
			continue
		}
		out = strings.ReplaceAll(out, secret, placeholder)
	}
	return out
}

// Error returns a new error whose message has secrets removed.
func (r *Redactor) Error(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s", r.String(err.Error()))
}

// Contains reports whether any registered secret appears in the scanned texts.
func (r *Redactor) Contains(texts ...string) bool {
	if r == nil {
		return false
	}
	for _, text := range texts {
		for _, secret := range r.secrets {
			if secret != "" && strings.Contains(text, secret) {
				return true
			}
		}
	}
	return false
}

// Scan returns an error if any registered secret appears in the scanned texts.
func (r *Redactor) Scan(texts ...string) error {
	if r.Contains(texts...) {
		return fmt.Errorf("secret material leaked into output")
	}
	return nil
}
