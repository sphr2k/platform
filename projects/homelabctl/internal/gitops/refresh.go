package gitops

import (
	"path/filepath"
	"sort"
	"strings"
)

const rootApplicationName = "homelab-root"

// ArgoRefreshTargets identifies Argo resources that need to notice a newly
// published GitOps render.
type ArgoRefreshTargets struct {
	Applications    []string
	ApplicationSets []string
}

// ResolveArgoRefreshTargets maps changed GitOps paths to their owning Argo
// Application or ApplicationSet. It does not request a sync.
func ResolveArgoRefreshTargets(render RenderResult, changeSet ChangeSet) (ArgoRefreshTargets, error) {
	applications := map[string]struct{}{}
	applicationSets := map[string]struct{}{}
	type componentPath struct {
		path           string
		name           string
		newApplication bool
	}
	componentPaths := make([]componentPath, 0, len(render.Components))
	addedDescriptors := map[string]struct{}{}
	for _, statusPath := range changeSet.Paths {
		status, changedPath, ok := statusPathParts(statusPath)
		if status == "A" && ok && strings.HasPrefix(changedPath, "rendered/_appset/") {
			addedDescriptors[changedPath] = struct{}{}
		}
	}

	for _, component := range render.Components {
		if component.Scope == "platform" && component.Name == "argocd-apps" {
			componentPaths = append(componentPaths, componentPath{path: "rendered/platform/argocd-apps", name: rootApplicationName})
			continue
		}
		name, appPath, err := componentApplication(render.SourceRoot, component)
		if err != nil {
			return ArgoRefreshTargets{}, err
		}
		_, newApplication := addedDescriptors[componentApplicationSetDescriptorPath(component)]
		componentPaths = append(componentPaths, componentPath{path: appPath, name: name, newApplication: newApplication})
	}

	for _, statusPath := range changeSet.Paths {
		_, changedPath, ok := statusPathParts(statusPath)
		if !ok {
			continue
		}
		switch {
		case changedPath == "root-app.yaml":
			applications[rootApplicationName] = struct{}{}
		case strings.HasPrefix(changedPath, "rendered/_appset/"):
			scope := strings.TrimPrefix(changedPath, "rendered/_appset/")
			scope, _, _ = strings.Cut(scope, "/")
			if scope == "apps" || scope == "platform" {
				applicationSets[scope] = struct{}{}
			}
		default:
			longestMatch := 0
			var owners []string
			for _, component := range componentPaths {
				if component.newApplication {
					continue
				}
				if changedPath == component.path || strings.HasPrefix(changedPath, component.path+"/") {
					if len(component.path) > longestMatch {
						longestMatch = len(component.path)
						owners = owners[:0]
					}
					if len(component.path) == longestMatch {
						owners = append(owners, component.name)
					}
				}
			}
			for _, owner := range owners {
				applications[owner] = struct{}{}
			}
		}
	}

	return ArgoRefreshTargets{
		Applications:    sortedKeys(applications),
		ApplicationSets: sortedKeys(applicationSets),
	}, nil
}

func statusPathParts(statusPath string) (status, path string, ok bool) {
	status, path, ok = strings.Cut(statusPath, "\t")
	if !ok || status == "" || path == "" {
		return "", "", false
	}
	return status, strings.TrimPrefix(path, "./"), true
}

func componentApplication(sourceRoot string, component Component) (name, path string, err error) {
	_, name, err = prefixedComponent(component.Name)
	if err != nil {
		return "", "", err
	}
	if sourceRoot != "" {
		overrides, err := applicationOverrides(filepath.Join(sourceRoot, "kluctl", component.Scope, component.Name, "application-overrides.yaml"))
		if err != nil {
			return "", "", err
		}
		if overrides.applicationName != "" {
			name = overrides.applicationName
		}
	}
	path = filepath.ToSlash(filepath.Join("rendered", component.Scope, component.Name))
	if component.SplitPhase != "" {
		_, splitName, err := prefixedComponent(component.SplitPhase)
		if err != nil {
			return "", "", err
		}
		name += "-" + splitName
		path = filepath.ToSlash(filepath.Join(path, component.SplitPhase))
	}
	return name, path, nil
}

func componentApplicationSetDescriptorPath(component Component) string {
	filename := component.Name + ".yaml"
	if component.SplitPhase != "" {
		filename = component.Name + "-" + component.SplitPhase + ".yaml"
	}
	return filepath.ToSlash(filepath.Join("rendered", "_appset", component.Scope, filename))
}

func sortedKeys(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}
