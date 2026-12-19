package update

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

func stageAppsInputs(repoRoot, workspace string, changes []Change, vendorPaths []string) (map[string]bool, error) {
	inputs := map[string]bool{"vendir.yml": true, "vendir.lock.yml": false}
	for _, change := range changes {
		if !safePlatformPath(change.File) {
			return nil, fmt.Errorf("unsafe update target %q", change.File)
		}
		inputs[change.File] = true
	}
	for _, path := range vendorPaths {
		inputs[path] = false
	}
	return inputs, copyAppsInputs(repoRoot, workspace, inputs)
}

func copyAppsInputs(repoRoot, workspace string, inputs map[string]bool) error {
	for path, required := range inputs {
		source := filepath.Join(repoRoot, filepath.FromSlash(path))
		for ancestor := path; ancestor != "."; ancestor = filepath.ToSlash(filepath.Dir(ancestor)) {
			info, err := os.Lstat(filepath.Join(repoRoot, filepath.FromSlash(ancestor)))
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("update input %s has symlink ancestor %s", path, ancestor)
			}
		}
		if _, err := os.Stat(source); os.IsNotExist(err) && !required {
			continue
		} else if err != nil {
			return fmt.Errorf("read update input %s: %w", path, err)
		}
		if err := copyPlatformRepository(source, filepath.Join(workspace, filepath.FromSlash(path))); err != nil {
			return fmt.Errorf("stage update input %s: %w", path, err)
		}
	}
	return nil
}

func publishAppsWorkspace(ctx context.Context, repoRoot string, before, after map[string]platformFileState, inputs map[string]bool, vendorPaths []string) error {
	changes := diffPlatformTrees(before, after)
	for _, change := range changes {
		_, selected := inputs[change.Path]
		for _, path := range vendorPaths {
			if strings.HasPrefix(change.Path, path+"/") {
				selected = true
			}
		}
		if !selected {
			return fmt.Errorf("vendir changed unrelated path %s", change.Path)
		}
	}
	currentWorkspace, err := os.MkdirTemp("", "homelab-app-inputs-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(currentWorkspace)
	if err := copyAppsInputs(repoRoot, currentWorkspace, inputs); err != nil {
		return err
	}
	current, err := snapshotPlatformTree(currentWorkspace)
	if err != nil {
		return err
	}
	if changed := diffPlatformTrees(before, current); len(changed) > 0 {
		return fmt.Errorf("update input %s changed during vendir synchronization; checkout unchanged", changed[0].Path)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, change := range changes {
		path := filepath.Join(repoRoot, filepath.FromSlash(change.Path))
		if state, exists := after[change.Path]; exists {
			if err := materializePlatformState(path, state); err != nil {
				return fmt.Errorf("write update path %s: %w", change.Path, err)
			}
		} else if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("delete update path %s: %w", change.Path, err)
		}
	}
	return nil
}

func changedVendirPaths(repoRoot string, changes []Change) ([]string, error) {
	var lines []int
	for _, change := range changes {
		if change.File == "vendir.yml" && change.Latest != change.Current {
			lines = append(lines, change.Line)
		}
	}
	if len(lines) == 0 {
		return nil, nil
	}
	config, err := readPlatformYAML(filepath.Join(repoRoot, "vendir.yml"))
	if err != nil {
		return nil, err
	}
	directories := yamlField(config, "directories")
	if directories == nil || directories.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("vendir configuration must declare directories")
	}
	selected := map[string]bool{}
	for _, line := range lines {
		found := false
		for _, directory := range directories.Content {
			contents := yamlField(directory, "contents")
			if contents == nil {
				continue
			}
			for _, content := range contents.Content {
				if !yamlContainsLine(content, line) {
					continue
				}
				dir, name := yamlString(directory, "path"), yamlString(content, "path")
				path := filepath.ToSlash(filepath.Join(dir, name))
				if !safePlatformPath(dir) || (name != "." && !safePlatformPath(name)) || !safePlatformPath(path) {
					return nil, fmt.Errorf("unsafe vendir content path %q/%q", dir, name)
				}
				selected[path] = true
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("update target vendir.yml:%d does not belong to a vendir content source", line)
		}
	}
	paths := make([]string, 0, len(selected))
	for path := range selected {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths, nil
}

func yamlContainsLine(node *yaml.Node, line int) bool {
	node = resolvedYAMLNode(node)
	if node == nil {
		return false
	}
	if node.Line == line {
		return true
	}
	for _, child := range node.Content {
		if yamlContainsLine(child, line) {
			return true
		}
	}
	return false
}
