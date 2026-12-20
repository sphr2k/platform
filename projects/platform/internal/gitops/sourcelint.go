package gitops

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// lintSourceYAMLKeys rejects non-string YAML mapping keys under the Kluctl
// source tree. Kluctl unmarshals manifests through map[interface{}]interface{},
// so a numeric key (for example an unquoted port in portLevelMtls) fails the
// render with "error marshaling into JSON: json: unsupported type".
// Catching it here names the offending file and line instead.
func lintSourceYAMLKeys(root string) error {
	base := filepath.Join(root, "kluctl")
	if _, err := os.Stat(base); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var violations []string
	err := filepath.WalkDir(base, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		name := strings.ToLower(entry.Name())
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}
		found, skip, lintErr := lintYAMLFileKeys(rel, path)
		if lintErr != nil {
			return lintErr
		}
		if skip {
			return nil
		}
		violations = append(violations, found...)
		return nil
	})
	if err != nil {
		return err
	}
	if len(violations) == 0 {
		return nil
	}
	sort.Strings(violations)
	const maxShown = 20
	shown := violations
	suffix := ""
	if len(violations) > maxShown {
		shown = violations[:maxShown]
		suffix = fmt.Sprintf("\n... and %d more", len(violations)-maxShown)
	}
	return fmt.Errorf("numeric/boolean YAML mapping keys under kluctl/ (Kluctl cannot marshal these to JSON; quote them):\n%s%s", strings.Join(shown, "\n"), suffix)
}

// lintYAMLFileKeys returns "rel:line: key" entries for non-string mapping
// keys in one file. skip is true when the file is not plain YAML (for
// example Jinja control flow), in which case there is nothing meaningful
// to lint before rendering.
func lintYAMLFileKeys(rel, path string) (found []string, skip bool, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	for {
		var node yaml.Node
		if err := decoder.Decode(&node); err != nil {
			if err == io.EOF {
				return found, false, nil
			}
			return nil, true, nil
		}
		collectNonStringKeys(rel, &node, &found)
	}
}

// nonStringScalarTags are YAML scalar tags Kluctl cannot marshal to JSON.
// Anything else (strings, including Jinja flow-mapping artifacts that only
// exist pre-render, and the YAML merge key) is left alone.
var nonStringScalarTags = map[string]struct{}{
	"!!int": {}, "!!float": {}, "!!bool": {},
}

// collectNonStringKeys walks a YAML node tree and records mapping keys with
// numeric or boolean scalar tags, for example an unquoted port in
// portLevelMtls.
func collectNonStringKeys(rel string, node *yaml.Node, found *[]string) {
	if node == nil {
		return
	}
	switch node.Kind {
	case yaml.DocumentNode:
		for _, child := range node.Content {
			collectNonStringKeys(rel, child, found)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Kind == yaml.ScalarNode {
				if _, bad := nonStringScalarTags[key.Tag]; bad {
					*found = append(*found, fmt.Sprintf("%s:%d: non-string mapping key %q", rel, key.Line, key.Value))
				}
			}
			collectNonStringKeys(rel, node.Content[i+1], found)
		}
	case yaml.SequenceNode, yaml.AliasNode:
		for _, child := range node.Content {
			collectNonStringKeys(rel, child, found)
		}
	}
}
