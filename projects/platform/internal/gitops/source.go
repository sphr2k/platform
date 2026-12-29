package gitops

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// sourceDir holds one directory per component below platform/ and apps/.
const sourceDir = "cluster"

// An App document holds fields of schema/. It never reaches the cluster. Every
// other document is a manifest.
const (
	appVersion = "homelab/v1"
	appKind    = "App"
)

var (
	numbered  = regexp.MustCompile(`^(\d\d)-([a-z0-9][a-z0-9-]*)$`)
	reference = regexp.MustCompile(`\$\{(platform\.[A-Za-z0-9_.-]+|file:[^}]+)\}`)
)

// source is one NN-name component directory. NN is the sync wave of its
// Argo CD Application.
type source struct {
	scope string
	dir   string
	name  string
	wave  int
	files []sourceFile
	app   componentFields
}

// sourceFile is one NN-name.yaml file. NN is the sync wave of its objects.
type sourceFile struct {
	path      string
	phase     string
	wave      int
	manifests []map[string]any
	app       *yaml.Node
}

// componentFields may appear in one file of a component and apply to all of it.
type componentFields struct {
	Namespace              string            `yaml:"namespace"`
	ApplicationAnnotations map[string]string `yaml:"applicationAnnotations"`
}

// loadSources reads the tree below cluster/ and resolves ${platform.…} and
// ${file:…}. References are resolved after parsing, so they cannot change the
// structure of a document.
func loadSources(root string, platform *yaml.Node) ([]source, error) {
	var result []source
	for _, scope := range []string{"platform", "apps"} {
		entries, err := os.ReadDir(filepath.Join(root, sourceDir, scope))
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			wave, name, err := splitNumber(entry.Name())
			if err != nil {
				return nil, fmt.Errorf("%s/%s/%s: %w", sourceDir, scope, entry.Name(), err)
			}
			if scope == "apps" {
				wave *= 10
			}
			item := source{scope: scope, dir: entry.Name(), name: name, wave: wave}
			if err := item.load(root, platform); err != nil {
				return nil, err
			}
			result = append(result, item)
		}
	}
	return result, nil
}

func splitNumber(value string) (int, string, error) {
	match := numbered.FindStringSubmatch(value)
	if match == nil {
		return 0, "", fmt.Errorf("expected a name like 20-example; the number is the sync wave")
	}
	number, err := strconv.Atoi(match[1])
	return number, match[2], err
}

func (s *source) load(root string, platform *yaml.Node) error {
	directory := filepath.Join(sourceDir, s.scope, s.dir)
	entries, err := os.ReadDir(filepath.Join(root, directory))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		path := filepath.Join(directory, entry.Name())
		phase, isYAML := strings.CutSuffix(entry.Name(), ".yaml")
		if !isYAML {
			return fmt.Errorf("%s: only .yaml files here; put other files in files/", path)
		}
		wave, _, err := splitNumber(phase)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		file := sourceFile{path: path, phase: phase, wave: wave}
		if err := file.load(root, platform); err != nil {
			return err
		}
		if file.app != nil {
			var fields componentFields
			if err := file.app.Decode(&fields); err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			if fields.Namespace != "" {
				if s.app.Namespace != "" {
					return fmt.Errorf("%s: namespace is already set in another file of %s", path, s.dir)
				}
				s.app.Namespace = fields.Namespace
			}
			if fields.ApplicationAnnotations != nil {
				if s.app.ApplicationAnnotations != nil {
					return fmt.Errorf("%s: applicationAnnotations is already set in another file of %s", path, s.dir)
				}
				s.app.ApplicationAnnotations = fields.ApplicationAnnotations
			}
		}
		s.files = append(s.files, file)
	}
	return nil
}

func (f *sourceFile) load(root string, platform *yaml.Node) error {
	content, err := os.ReadFile(filepath.Join(root, f.path))
	if err != nil {
		return err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	for {
		var document yaml.Node
		if err := decoder.Decode(&document); err == io.EOF {
			return nil
		} else if err != nil {
			return fmt.Errorf("%s: %w", f.path, err)
		}
		node := document.Content[0]
		if node.Kind == yaml.ScalarNode && node.ShortTag() == "!!null" {
			continue
		}
		if node.Kind != yaml.MappingNode {
			return fmt.Errorf("%s:%d: expected a mapping", f.path, node.Line)
		}
		plainDates(node)
		resolver := resolver{platform: platform, files: filepath.Join(root, filepath.Dir(f.path), "files"), path: f.path}
		if err := resolver.resolve(node); err != nil {
			return err
		}
		version, kind := field(node, "apiVersion"), field(node, "kind")
		if version == nil || kind == nil {
			return fmt.Errorf("%s:%d: a document needs apiVersion and kind; %s %s holds the fields of schema/", f.path, node.Line, appVersion, appKind)
		}
		if version.Value == appVersion {
			if kind.Value != appKind {
				return fmt.Errorf("%s:%d: %s has only the kind %s", f.path, kind.Line, appVersion, appKind)
			}
			if f.app != nil {
				return fmt.Errorf("%s:%d: a file has at most one %s document", f.path, node.Line, appKind)
			}
			f.app = node
			continue
		}
		manifest, err := decodeMapping(node)
		if err != nil {
			return fmt.Errorf("%s: %w", f.path, err)
		}
		f.manifests = append(f.manifests, manifest)
	}
}

type resolver struct {
	platform *yaml.Node
	files    string
	path     string
}

func (r resolver) resolve(node *yaml.Node) error {
	if node.Kind == yaml.MappingNode {
		for index := 0; index < len(node.Content); index += 2 {
			// Kubernetes objects have string keys only.
			if key := node.Content[index]; key.ShortTag() != "!!str" && key.ShortTag() != "!!merge" {
				return fmt.Errorf("%s:%d: quote the key %s", r.path, key.Line, key.Value)
			}
			if err := r.resolve(node.Content[index+1]); err != nil {
				return err
			}
		}
		return nil
	}
	for _, child := range node.Content {
		if err := r.resolve(child); err != nil {
			return err
		}
	}
	if node.Kind != yaml.ScalarNode {
		return nil
	}
	matches := reference.FindAllStringSubmatchIndex(node.Value, -1)
	if matches == nil {
		return nil
	}
	fail := func(err error) error { return fmt.Errorf("%s:%d: %w", r.path, node.Line, err) }
	// A value that is only a reference keeps the type of what it refers to.
	if len(matches) == 1 && matches[0][0] == 0 && matches[0][1] == len(node.Value) {
		target, err := r.lookup(node.Value[2 : len(node.Value)-1])
		if err != nil {
			return fail(err)
		}
		line := node.Line
		*node = *target
		node.Line, node.Anchor = line, ""
		return nil
	}
	var text strings.Builder
	last := 0
	for _, match := range matches {
		target, err := r.lookup(node.Value[match[2]:match[3]])
		if err != nil {
			return fail(err)
		}
		if target.Kind != yaml.ScalarNode {
			return fail(fmt.Errorf("%s is not a single value", node.Value[match[0]:match[1]]))
		}
		text.WriteString(node.Value[last:match[0]])
		text.WriteString(target.Value)
		last = match[1]
	}
	text.WriteString(node.Value[last:])
	node.Value, node.Tag = text.String(), "!!str"
	return nil
}

// plainDates keeps an unquoted date as text, as Kubernetes expects it.
func plainDates(node *yaml.Node) {
	if node.Kind == yaml.ScalarNode && node.ShortTag() == "!!timestamp" {
		node.Tag = "!!str"
	}
	for _, child := range node.Content {
		plainDates(child)
	}
}

func (r resolver) lookup(name string) (*yaml.Node, error) {
	if file, ok := strings.CutPrefix(name, "file:"); ok {
		content, err := os.ReadFile(filepath.Join(r.files, file))
		if err != nil {
			return nil, err
		}
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: string(content)}, nil
	}
	node := r.platform
	for _, key := range strings.Split(strings.TrimPrefix(name, "platform."), ".") {
		if node = field(node, key); node == nil {
			return nil, fmt.Errorf("%s is not in platform.yaml", name)
		}
	}
	return node, nil
}

// field returns the value of a mapping key and follows aliases.
func field(node *yaml.Node, key string) *yaml.Node {
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			value := node.Content[index+1]
			for value.Kind == yaml.AliasNode {
				value = value.Alias
			}
			return value
		}
	}
	return nil
}

func decodeMapping(node *yaml.Node) (map[string]any, error) {
	var result map[string]any
	err := node.Decode(&result)
	return result, err
}
