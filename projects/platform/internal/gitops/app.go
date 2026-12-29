package gitops

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"cuelang.org/go/cue"
	"cuelang.org/go/cue/cuecontext"
	cueerrors "cuelang.org/go/cue/errors"
	"cuelang.org/go/cue/load"
	"gopkg.in/yaml.v3"
)

// appSchema turns App documents into Kubernetes objects. The CUE package in
// schema/ defines #App, the allowed fields, #Phase, their objects, and
// #Applications, the Argo CD side.
type appSchema struct {
	context  *cue.Context
	root     cue.Value
	platform cue.Value
	// Every file of every component as written, so an app can collect what
	// other components declare.
	apps cue.Value
}

func loadAppSchema(root string, platform map[string]any, sources []source) (*appSchema, error) {
	instance := load.Instances([]string{"./schema"}, &load.Config{Dir: root})[0]
	if instance.Err != nil {
		return nil, schemaError(instance.Err)
	}
	apps := []map[string]any{}
	for _, item := range sources {
		for _, file := range item.files {
			if file.app == nil {
				continue
			}
			data, err := decodeMapping(file.app)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", file.path, err)
			}
			apps = append(apps, map[string]any{"namespace": item.app.Namespace, "app": data})
		}
	}
	context := cuecontext.New()
	value := context.BuildInstance(instance)
	if err := value.Err(); err != nil {
		return nil, schemaError(err)
	}
	return &appSchema{context: context, root: value, platform: context.Encode(platform), apps: context.Encode(apps)}, nil
}

func (s *appSchema) phase(file sourceFile, namespace string) ([]map[string]any, error) {
	data, err := decodeMapping(file.app)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file.path, err)
	}
	input := s.context.Encode(data)
	app := s.root.LookupPath(cue.ParsePath("#App")).Unify(input)
	if err := app.Validate(cue.Concrete(true), cue.Final()); err != nil {
		return nil, inputError(file, err)
	}
	phase := s.root.LookupPath(cue.ParsePath("#Phase")).
		FillPath(cue.ParsePath("platform"), s.platform).
		FillPath(cue.ParsePath("apps"), s.apps).
		FillPath(cue.ParsePath("wave"), file.wave).
		FillPath(cue.ParsePath("app"), input)
	if namespace != "" {
		phase = phase.FillPath(cue.ParsePath("namespace"), namespace)
	}
	objects, err := schemaObjects(phase)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file.path, err)
	}
	return objects, nil
}

// applications renders the ApplicationSets and the root Application.
func (s *appSchema) applications(sources []source) (objects []map[string]any, root map[string]any, err error) {
	components := make([]map[string]any, 0, len(sources))
	for _, item := range sources {
		annotations := item.app.ApplicationAnnotations
		if annotations == nil {
			annotations = map[string]string{}
		}
		components = append(components, map[string]any{
			"scope": item.scope, "name": item.name, "wave": item.wave, "annotations": annotations,
			"path": strings.Join([]string{"rendered", item.scope, item.dir}, "/"),
		})
	}
	value := s.root.LookupPath(cue.ParsePath("#Applications")).
		FillPath(cue.ParsePath("platform"), s.platform).
		FillPath(cue.ParsePath("components"), components)
	if objects, err = schemaObjects(value); err != nil {
		return nil, nil, err
	}
	err = decodeCUE(value.LookupPath(cue.ParsePath("root")), &root)
	return objects, root, err
}

func schemaObjects(value cue.Value) ([]map[string]any, error) {
	var byKey map[string]map[string]any
	if err := decodeCUE(value.LookupPath(cue.ParsePath("objects")), &byKey); err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	objects := make([]map[string]any, 0, len(keys))
	for _, key := range keys {
		objects = append(objects, byKey[key])
	}
	return objects, nil
}

func decodeCUE(value cue.Value, target any) error {
	content, err := value.MarshalJSON()
	if err != nil {
		return schemaError(err)
	}
	// YAML decoding keeps integers as integers.
	return yaml.NewDecoder(bytes.NewReader(content)).Decode(target)
}

// schemaError reports a mistake inside schema/.
func schemaError(err error) error {
	return errors.New(strings.TrimSpace(cueerrors.Details(err, nil)))
}

// inputError reports a mistake in a source file with its line there.
func inputError(file sourceFile, err error) error {
	var lines []string
	seen := map[string]bool{}
	for _, item := range cueerrors.Errors(err) {
		path := item.Path()
		if len(path) > 0 && path[0] == "#App" {
			path = path[1:]
		}
		format, arguments := item.Msg()
		message := fmt.Sprintf(format, arguments...)
		// The members of a disjunction follow as errors of their own.
		if strings.Contains(message, "errors in empty disjunction") {
			continue
		}
		line := fmt.Sprintf("%s:%d: %s: %s", file.path, lineOf(file.app, path), strings.Join(path, "."), message)
		if !seen[line] {
			seen[line] = true
			lines = append(lines, line)
		}
	}
	return errors.New(strings.Join(lines, "\n"))
}

// lineOf returns the line of the deepest part of path that exists.
func lineOf(node *yaml.Node, path []string) int {
	line := node.Line
	for _, name := range path {
		var next *yaml.Node
		if unquoted := ""; json.Unmarshal([]byte(name), &unquoted) == nil {
			name = unquoted
		}
		switch node.Kind {
		case yaml.MappingNode:
			for index := 0; index < len(node.Content); index += 2 {
				if node.Content[index].Value == name {
					line, next = node.Content[index].Line, node.Content[index+1]
				}
			}
		case yaml.SequenceNode:
			for index, child := range node.Content {
				if fmt.Sprint(index) == name {
					line, next = child.Line, child
				}
			}
		}
		if next == nil {
			break
		}
		node = next
	}
	return line
}
