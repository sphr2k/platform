package update

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/mod/semver"
	"gopkg.in/yaml.v3"
)

const platformBundleRepository = "ghcr.io/sphr2k/homelab-platform-components-bundle"

type PlatformConsumer struct {
	Path    string
	Current string
	Next    string
}

type platformSource struct {
	directory string
	content   string
	path      string
	bundle    *yaml.Node
}

type platformBundle struct{ tag, image string }

func (bundle platformBundle) String() string {
	tag := bundle.tag
	if tag == "" {
		tag = "unknown"
	}
	_, digest, ok := strings.Cut(bundle.image, "@sha256:")
	if !ok {
		return tag
	}
	return fmt.Sprintf("%s (%.12s)", tag, digest)
}

func bundleRepository(image string) string {
	image, _, _ = strings.Cut(image, "@")
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		image = image[:i]
	}
	return image
}

func resolvedYAMLNode(node *yaml.Node) *yaml.Node {
	for node != nil {
		switch node.Kind {
		case yaml.DocumentNode:
			if len(node.Content) != 1 {
				return node
			}
			node = node.Content[0]
		case yaml.AliasNode:
			node = node.Alias
		default:
			return node
		}
	}
	return nil
}

func yamlField(node *yaml.Node, key string) *yaml.Node {
	node = resolvedYAMLNode(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return resolvedYAMLNode(node.Content[i+1])
		}
	}
	return nil
}

func yamlString(node *yaml.Node, key string) string {
	if value := yamlField(node, key); value != nil {
		return value.Value
	}
	return ""
}

func setYAMLField(node *yaml.Node, key string, value *yaml.Node) {
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			node.Content[i+1] = value
			return
		}
	}
	node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func yamlScalar(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}

func readPlatformYAML(path string) (*yaml.Node, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// Decode once into a map to reject duplicate keys before retaining the YAML AST.
	var check map[string]any
	if err := yaml.Unmarshal(data, &check); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	var node yaml.Node
	if err := yaml.Unmarshal(data, &node); err != nil {
		return nil, err
	}
	if len(node.Content) != 1 || node.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s must contain a YAML mapping", path)
	}
	return &node, nil
}

func writePlatformYAML(path string, node *yaml.Node) error {
	var data bytes.Buffer
	encoder := yaml.NewEncoder(&data)
	encoder.SetIndent(2)
	if err := encoder.Encode(node); err != nil {
		return err
	}
	if err := encoder.Close(); err != nil {
		return err
	}
	mode := os.FileMode(0644)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	return os.WriteFile(path, data.Bytes(), mode)
}

func platformSources(config *yaml.Node) ([]platformSource, error) {
	directories := yamlField(config, "directories")
	if directories == nil || directories.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("vendir configuration must declare directories")
	}
	var result []platformSource
	var roots []string
	for _, directory := range directories.Content {
		dir := yamlString(directory, "path")
		contents := yamlField(directory, "contents")
		if contents == nil {
			continue
		}
		for _, content := range contents.Content {
			name := yamlString(content, "path")
			path := filepath.ToSlash(filepath.Join(dir, name))
			roots = append(roots, path)
			bundle := yamlField(content, "imgpkgBundle")
			if bundleRepository(yamlString(bundle, "image")) != platformBundleRepository {
				continue
			}
			if !safePlatformPath(dir) || (name != "." && !safePlatformPath(name)) || !safePlatformPath(path) {
				return nil, fmt.Errorf("unsafe HPC consumer path %q/%q", dir, name)
			}
			result = append(result, platformSource{directory: dir, content: name, path: path, bundle: bundle})
		}
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("no HPC imgpkgBundle consumers declared in vendir.yml")
	}
	for _, source := range result {
		matches := 0
		for _, root := range roots {
			if root == source.path {
				matches++
			} else if strings.HasPrefix(root, source.path+"/") || strings.HasPrefix(source.path, root+"/") {
				return nil, fmt.Errorf("overlapping HPC consumer %s and vendir content %s", source.path, root)
			}
		}
		if matches != 1 {
			return nil, fmt.Errorf("ambiguous HPC consumer path %s", source.path)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].path < result[j].path })
	return result, nil
}

func safePlatformPath(path string) bool {
	return path != "" && path != "." && !filepath.IsAbs(path) && filepath.Clean(path) == path && path != ".." && !strings.HasPrefix(path, "../")
}

func lockContent(lock *yaml.Node, source platformSource, create bool) (*yaml.Node, error) {
	directories := yamlField(lock, "directories")
	if directories == nil && create {
		directories = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		setYAMLField(lock.Content[0], "directories", directories)
	}
	if directories == nil {
		return nil, nil
	}
	var found *yaml.Node
	for _, directory := range directories.Content {
		if yamlString(directory, "path") != source.directory {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("duplicate vendir lock directory %s", source.directory)
		}
		found = directory
	}
	if found == nil && create {
		found = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setYAMLField(found, "path", yamlScalar(source.directory))
		setYAMLField(found, "contents", &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"})
		directories.Content = append(directories.Content, found)
	}
	if found == nil {
		return nil, nil
	}
	contents := yamlField(found, "contents")
	if contents == nil {
		return nil, fmt.Errorf("missing lock contents for %s", source.directory)
	}
	var item *yaml.Node
	for _, content := range contents.Content {
		if yamlString(content, "path") == source.content {
			if item != nil {
				return nil, fmt.Errorf("duplicate vendir lock consumer %s", source.path)
			}
			item = content
		}
	}
	if item == nil && create {
		item = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setYAMLField(item, "path", yamlScalar(source.content))
		contents.Content = append(contents.Content, item)
	}
	return item, nil
}

func lockedPlatformBundle(lock *yaml.Node, source platformSource) (platformBundle, error) {
	item, err := lockContent(lock, source, false)
	if err != nil {
		return platformBundle{}, err
	}
	bundle := yamlField(item, "imgpkgBundle")
	return platformBundle{tag: yamlString(bundle, "tag"), image: yamlString(bundle, "image")}, nil
}

func aggregatePlatformRefs(consumers []PlatformConsumer) string {
	refs := map[string]bool{}
	for _, consumer := range consumers {
		refs[consumer.Current] = true
	}
	values := make([]string, 0, len(refs))
	for ref := range refs {
		values = append(values, ref)
	}
	sort.Strings(values)
	if len(values) == 0 {
		return "unknown"
	}
	if len(values) == 1 {
		return values[0]
	}
	return "mixed: " + strings.Join(values, ", ")
}

func (operation PlatformOperation) resolvePlatformBundle(ctx context.Context, workspace string, progress Progress) (platformBundle, error) {
	resolver, err := os.MkdirTemp(filepath.Dir(workspace), "resolve-")
	if err != nil {
		return platformBundle{}, err
	}
	defer os.RemoveAll(resolver)
	config := `apiVersion: vendir.k14s.io/v1alpha1
kind: Config
directories:
- path: bundle
  contents:
  - path: source
    imgpkgBundle:
      image: ` + platformBundleRepository + `
      tagSelection:
        semver:
          constraints: '>0.0.0'
`
	if err := os.WriteFile(filepath.Join(resolver, "vendir.yml"), []byte(config), 0644); err != nil {
		return platformBundle{}, err
	}
	if progress != nil {
		progress("resolving latest published HPC bundle through vendir")
	}
	if err := operation.runVendir(ctx, resolver, "sync", "--chdir", resolver, "--lock-file", "vendir.lock.yml"); err != nil {
		return platformBundle{}, err
	}
	lock, err := readPlatformYAML(filepath.Join(resolver, "vendir.lock.yml"))
	if err != nil {
		return platformBundle{}, err
	}
	target, err := lockedPlatformBundle(lock, platformSource{directory: "bundle", content: "source", path: "bundle/source"})
	if err != nil {
		return platformBundle{}, err
	}
	if !semver.IsValid(platformSemver(target.tag)) || semver.Prerelease(platformSemver(target.tag)) != "" || bundleRepository(target.image) != platformBundleRepository || !strings.Contains(target.image, "@sha256:") {
		return platformBundle{}, fmt.Errorf("vendir did not resolve a stable HPC bundle tag and digest: %s", target)
	}
	_, digest, _ := strings.Cut(target.image, "@sha256:")
	if len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "" {
		return platformBundle{}, fmt.Errorf("vendir resolved an invalid bundle digest")
	}
	return target, nil
}

func pinPlatformSources(config, lock *yaml.Node, sources []platformSource, target platformBundle) ([]PlatformConsumer, error) {
	consumers := make([]PlatformConsumer, 0, len(sources))
	for _, source := range sources {
		current, err := lockedPlatformBundle(lock, source)
		if err != nil {
			return nil, err
		}
		if semver.IsValid(platformSemver(current.tag)) && semver.Compare(platformSemver(current.tag), platformSemver(target.tag)) > 0 {
			return nil, fmt.Errorf("consumer %s is newer than resolved target %s; refusing downgrade", source.path, target.tag)
		}
		pinned := strings.TrimPrefix(strings.Split(yamlString(source.bundle, "image"), "@")[0], platformBundleRepository+":")
		if selection := yamlField(source.bundle, "tagSelection"); selection != nil {
			constraint := strings.TrimSpace(yamlString(yamlField(selection, "semver"), "constraints"))
			exact := strings.TrimSpace(strings.TrimLeft(constraint, "="))
			if semver.IsValid(platformSemver(exact)) {
				pinned = exact
			}
		}
		if semver.IsValid(platformSemver(pinned)) && semver.Compare(platformSemver(pinned), platformSemver(target.tag)) > 0 {
			return nil, fmt.Errorf("consumer %s is pinned newer than resolved target %s; refusing downgrade", source.path, target.tag)
		}
		consumers = append(consumers, PlatformConsumer{Path: source.path, Current: current.String(), Next: target.String()})
		setYAMLField(source.bundle, "image", yamlScalar(platformBundleRepository))
		selection := yamlField(source.bundle, "tagSelection")
		if selection == nil {
			selection = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			setYAMLField(source.bundle, "tagSelection", selection)
		}
		// The explicit updater selects one release; previous filtering rules must not
		// exclude that selected tag on later ordinary syncs.
		selection.Content = nil
		constraint := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setYAMLField(constraint, "constraints", yamlScalar("="+strings.TrimPrefix(target.tag, "v")))
		setYAMLField(selection, "semver", constraint)
		item, err := lockContent(lock, source, true)
		if err != nil {
			return nil, err
		}
		bundle := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setYAMLField(bundle, "image", yamlScalar(target.image))
		setYAMLField(bundle, "tag", yamlScalar(target.tag))
		setYAMLField(item, "imgpkgBundle", bundle)
	}
	return consumers, nil
}

func (operation PlatformOperation) runVendir(ctx context.Context, workspace string, args ...string) error {
	runner := operation.Run
	if runner == nil {
		runner = runCommand
	}
	_, stderr, err := runner(ctx, workspace, os.Environ(), "vendir", args...)
	if err != nil {
		message := strings.TrimSpace(string(stderr))
		if strings.Contains(strings.ToLower(message), "token provided does not match expected scopes") {
			message += "\nGHCR package access requires read:packages; run: gh auth refresh -h github.com -s read:packages"
		}
		return fmt.Errorf("vendir sync failed: %w: %s", err, message)
	}
	return nil
}

func platformPathSelected(path string, sources []platformSource) bool {
	if path == "vendir.yml" || path == "vendir.lock.yml" {
		return true
	}
	for _, source := range sources {
		if path == source.path || strings.HasPrefix(path, source.path+"/") || strings.HasPrefix(source.path, path+"/") {
			return true
		}
	}
	return false
}

func platformSemver(tag string) string { return "v" + strings.TrimPrefix(tag, "v") }

func unrelatedPlatformLocks(lock *yaml.Node, sources []platformSource) (map[string]any, error) {
	result := map[string]any{}
	directories := yamlField(lock, "directories")
	if directories == nil {
		return result, nil
	}
	for _, directory := range directories.Content {
		dir := yamlString(directory, "path")
		contents := yamlField(directory, "contents")
		if contents == nil {
			continue
		}
		for _, content := range contents.Content {
			name := yamlString(content, "path")
			selected := false
			for _, source := range sources {
				if source.directory == dir && source.content == name {
					selected = true
					break
				}
			}
			if selected {
				continue
			}
			var value any
			if err := content.Decode(&value); err != nil {
				return nil, err
			}
			key := dir + "/" + name
			if _, exists := result[key]; exists {
				return nil, fmt.Errorf("duplicate unrelated lock consumer %s", key)
			}
			result[key] = value
		}
	}
	return result, nil
}
