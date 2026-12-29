package gitops

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"cuelang.org/go/cue"
	"cuelang.org/go/cue/ast"
	"cuelang.org/go/cue/cuecontext"
	cueerrors "cuelang.org/go/cue/errors"
	"cuelang.org/go/encoding/jsonschema"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	serializer "k8s.io/apimachinery/pkg/runtime/serializer/json"
	"k8s.io/client-go/kubernetes/scheme"
)

// origin is a rendered object and the source it came from.
type origin struct {
	source string
	object map[string]any
}

// checkSchemas compares every object with its schema: the CRDs of the same
// render, or the Go types for the APIs that Kubernetes ships. It returns the
// kinds that have neither.
func checkSchemas(objects []origin) (unchecked []string, err error) {
	context := cuecontext.New()
	crds := map[schema.GroupKind]map[string]any{}
	for _, item := range objects {
		if item.object["kind"] == "CustomResourceDefinition" {
			spec, _ := item.object["spec"].(map[string]any)
			names, _ := spec["names"].(map[string]any)
			crds[schema.GroupKind{Group: stringValue(spec["group"]), Kind: stringValue(names["kind"])}] = item.object
		}
	}
	builtin := serializer.NewSerializerWithOptions(serializer.DefaultMetaFactory, scheme.Scheme, scheme.Scheme, serializer.SerializerOptions{Strict: true})
	schemas := map[schema.GroupKind]map[string]cue.Value{}
	missing := map[string]bool{}
	var problems []error
	for _, item := range objects {
		kind := schema.FromAPIVersionAndKind(stringValue(item.object["apiVersion"]), stringValue(item.object["kind"]))
		metadata, _ := item.object["metadata"].(map[string]any)
		report := func(message string) {
			problems = append(problems, fmt.Errorf("%s: %s/%s: %s", item.source, kind.Kind, stringValue(metadata["name"]), message))
		}
		crd, custom := crds[kind.GroupKind()]
		if !custom {
			if !scheme.Scheme.Recognizes(kind) {
				missing[kind.Kind] = true
				continue
			}
			content, err := json.Marshal(item.object)
			if err != nil {
				return nil, err
			}
			if _, _, err := builtin.Decode(content, nil, nil); err != nil {
				if strict, ok := runtime.AsStrictDecodingError(err); ok {
					for _, problem := range strict.Errors() {
						report(problem.Error())
					}
				} else {
					report(err.Error())
				}
			}
			continue
		}
		versions, ok := schemas[kind.GroupKind()]
		if !ok {
			if versions, err = crdSchemas(context, crd); err != nil {
				return nil, fmt.Errorf("schema of %s: %w", kind.GroupKind(), err)
			}
			schemas[kind.GroupKind()] = versions
		}
		version, ok := versions[kind.Version]
		if !ok {
			report("the CRD has no version " + kind.Version)
			continue
		}
		if err := version.Unify(context.Encode(item.object)).Validate(cue.Concrete(true), cue.Final()); err != nil {
			seen := map[string]bool{}
			for _, problem := range cueerrors.Errors(err) {
				format, arguments := problem.Msg()
				path := problem.Path()
				if len(path) > 0 && strings.HasPrefix(path[0], "#") {
					path = path[1:]
				}
				message := strings.Join(path, ".") + ": " + fmt.Sprintf(format, arguments...)
				if !seen[message] && !strings.Contains(message, "errors in empty disjunction") {
					seen[message] = true
					report(message)
				}
			}
		}
	}
	return slices.Sorted(maps.Keys(missing)), errors.Join(problems...)
}

// crdSchemas returns one closed definition per version of a CRD.
func crdSchemas(context *cue.Context, crd map[string]any) (map[string]cue.Value, error) {
	extracted, err := jsonschema.ExtractCRDs(context.Encode(crd), nil)
	if err != nil {
		return nil, err
	}
	result := map[string]cue.Value{}
	for _, item := range extracted {
		for version, file := range item.Versions {
			// Only a definition rejects unknown fields.
			var outer, fields []ast.Decl
			for _, declaration := range file.Decls {
				switch declaration.(type) {
				case *ast.Package, *ast.ImportDecl:
					outer = append(outer, declaration)
				default:
					fields = append(fields, declaration)
				}
			}
			file.Decls = append(outer, &ast.Field{Label: ast.NewIdent("#Object"), Value: &ast.StructLit{Elts: fields}})
			value := context.BuildFile(file).LookupPath(cue.ParsePath("#Object"))
			if err := value.Err(); err != nil {
				return nil, schemaError(err)
			}
			result[version] = value
		}
	}
	return result, nil
}
