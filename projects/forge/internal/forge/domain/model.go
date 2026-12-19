package domain

import (
	"errors"
	"fmt"
	"path"
	"regexp"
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
			if allowPatterns && strings.ContainsAny(name, "*?") {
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
func Covers(grants []Grant, request TokenRequest) bool {
	if err := ValidateRequest(request); err != nil {
		return false
	}
	// Every repository/permission pair must be covered independently.
	for perm, level := range request.Permissions.Repository {
		if request.Scope.Repositories.Selection == "all" {
			if !hasGrant(grants, request.Scope.Owner, "", true, "repository", perm, level) {
				return false
			}
		} else {
			for _, repo := range request.Scope.Repositories.Names {
				if !hasGrant(grants, request.Scope.Owner, repo, false, "repository", perm, level) {
					return false
				}
			}
		}
	}
	for perm, level := range request.Permissions.Organization {
		if !hasGrant(grants, request.Scope.Owner, "", false, "organization", perm, level) {
			return false
		}
	}
	return true
}
func hasGrant(grants []Grant, owner, repo string, all bool, category, permission, level string) bool {
	for _, g := range grants {
		if !strings.EqualFold(g.Scope.Owner, owner) {
			continue
		}
		levels := g.Permissions.Repository
		if category == "organization" {
			levels = g.Permissions.Organization
		}
		maxLevel, ok := levels[permission]
		if !ok || !LevelCovers(maxLevel, level) {
			continue
		}
		if category == "organization" {
			return true
		}
		if g.Scope.Repositories.Selection == "all" {
			return true
		}
		if all {
			continue
		}
		for _, pattern := range g.Scope.Repositories.Names {
			match, _ := path.Match(strings.ToLower(pattern), strings.ToLower(repo))
			if match {
				return true
			}
		}
	}
	return false
}
func LevelCovers(max, requested string) bool {
	if max == requested {
		return true
	}
	return max == "write" && requested == "read"
}
