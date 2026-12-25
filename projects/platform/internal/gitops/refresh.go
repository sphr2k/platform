package gitops

import (
	"sort"
	"strings"
)

const rootApplicationName = "homelab-root"

// applicationsPath holds the list of all Applications in the GitOps repository.
const applicationsPath = "rendered/platform/" + applicationsDir

// RefreshTargets names the Argo CD Applications that own changed GitOps
// paths. It does not request a sync. A new Application does not exist yet; the
// root Application creates it.
func RefreshTargets(render RenderResult, changeSet ChangeSet) []string {
	owners := map[string]string{applicationsPath: rootApplicationName}
	for _, component := range render.Components {
		owners[component.Path()] = component.Name
	}
	existing := map[string]bool{}
	names := map[string]bool{}
	for _, line := range changeSet.Paths {
		status, path, _ := strings.Cut(line, "\t")
		if path == "root-app.yaml" {
			names[rootApplicationName] = true
			continue
		}
		parts := strings.SplitN(path, "/", 4)
		if len(parts) < 4 {
			continue
		}
		owner := owners[strings.Join(parts[:3], "/")]
		if owner != "" {
			names[owner] = true
			existing[owner] = existing[owner] || status != "A"
		}
	}
	if names[rootApplicationName] {
		// With a changed application list, a component of added files only is new.
		for name := range names {
			if name != rootApplicationName && !existing[name] {
				delete(names, name)
			}
		}
	}
	result := make([]string, 0, len(names))
	for name := range names {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}
