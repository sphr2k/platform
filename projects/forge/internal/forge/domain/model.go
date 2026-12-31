package domain

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

type RepositorySelection struct {
	Selection string   `json:"selection" yaml:"selection"`
	Names     []string `json:"names,omitempty" yaml:"names,omitempty"`
}
type Scope struct {
	Owner        string              `json:"owner" yaml:"owner"`
	Repositories RepositorySelection `json:"repositories" yaml:"repositories"`
}
type PermissionSet struct {
	Repository   map[string]string `json:"repository,omitempty" yaml:"repository,omitempty"`
	Organization map[string]string `json:"organization,omitempty" yaml:"organization,omitempty"`
}
type TokenRequest struct {
	Scope       Scope         `json:"scope"`
	Permissions PermissionSet `json:"permissions"`
}
type Grant struct {
	Scope       Scope         `json:"scope" yaml:"scope"`
	Permissions PermissionSet `json:"permissions" yaml:"permissions"`
}

// Exact returns the names in the selection that are no patterns. Only these can be requested.
func (s RepositorySelection) Exact() []string {
	return slices.DeleteFunc(slices.Clone(s.Names), isPattern)
}

func isPattern(name string) bool { return strings.ContainsAny(name, "*?") }

var resourceName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func ValidateScope(scope Scope, allowPatterns bool) error {
	if !resourceName.MatchString(scope.Owner) {
		return errors.New("invalid GitHub owner")
	}
	switch scope.Repositories.Selection {
	case "all":
		if len(scope.Repositories.Names) > 0 {
			return errors.New("all must omit repository names")
		}
	case "selected":
		if len(scope.Repositories.Names) == 0 || len(scope.Repositories.Names) > 500 {
			return errors.New("selected requires 1..500 repositories")
		}
		seen := map[string]bool{}
		for _, name := range scope.Repositories.Names {
			valid := resourceName.MatchString(name)
			if allowPatterns && isPattern(name) {
				_, err := path.Match(name, "sample")
				valid = err == nil && !strings.Contains(name, "/")
			}
			if !valid || name == "." || name == ".." {
				return fmt.Errorf("invalid repository selector %q", name)
			}
			key := strings.ToLower(name)
			if seen[key] {
				return errors.New("duplicate repository name")
			}
			seen[key] = true
		}
	default:
		return errors.New("repository selection must be all or selected")
	}
	return nil
}
func ValidateRequest(r TokenRequest) error {
	if err := ValidateScope(r.Scope, false); err != nil {
		return err
	}
	if len(r.Permissions.Repository)+len(r.Permissions.Organization) == 0 {
		return errors.New("permissions required")
	}
	return ValidatePermissions(r.Permissions)
}

// Covers reports whether the grants together allow the request. Every repository needs its own cover: a grant
// for one repository adds nothing to another.
func Covers(grants []Grant, request TokenRequest) bool {
	if err := ValidateRequest(request); err != nil {
		return false
	}
	owner, repositories := request.Scope.Owner, request.Scope.Repositories.Names
	if request.Scope.Repositories.Selection == "all" {
		repositories = []string{""}
	}
	for _, repo := range repositories {
		// Even with organization permissions only, the token can read the metadata of the repositories it names.
		if !slices.ContainsFunc(grants, func(g Grant) bool { return g.Scope.contains(owner, repo) }) {
			return false
		}
		for permission, level := range request.Permissions.Repository {
			if !slices.ContainsFunc(grants, func(g Grant) bool {
				return g.Scope.contains(owner, repo) && LevelCovers(g.Permissions.Repository[permission], level)
			}) {
				return false
			}
		}
	}
	for permission, level := range request.Permissions.Organization {
		if !slices.ContainsFunc(grants, func(g Grant) bool {
			return strings.EqualFold(g.Scope.Owner, owner) && LevelCovers(g.Permissions.Organization[permission], level)
		}) {
			return false
		}
	}
	return true
}

// contains reports whether the scope includes the repository or, without a name, every repository of the owner.
func (s Scope) contains(owner, repo string) bool {
	if !strings.EqualFold(s.Owner, owner) {
		return false
	}
	if s.Repositories.Selection == "all" {
		return true
	}
	return repo != "" && slices.ContainsFunc(s.Repositories.Names, func(pattern string) bool {
		match, _ := path.Match(strings.ToLower(pattern), strings.ToLower(repo))
		return match
	})
}

func LevelCovers(max, requested string) bool {
	if max == requested {
		return true
	}
	return max == "write" && requested == "read"
}
