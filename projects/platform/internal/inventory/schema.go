package inventory

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v4"
)

//go:embed platform.schema.json
var schemaSource string

var schema = compileSchema()

func compileSchema() *jsonschema.Schema {
	const name = "platform.schema.json"
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(schemaSource))
	if err != nil {
		panic(err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(name, doc); err != nil {
		panic(err)
	}
	return compiler.MustCompile(name)
}

// ValidateDocument accepts one YAML document and reports paths, never field values.
func ValidateDocument(data []byte) error {
	var doc map[string]any
	d := yaml.NewDecoder(bytes.NewReader(data))
	if d.Decode(&doc) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("expected one inventory document with unique keys")
	}
	if err := schema.Validate(doc); err != nil {
		var v *jsonschema.ValidationError
		if errors.As(err, &v) {
			unit := v.DetailedOutput()
			for len(unit.Errors) > 0 {
				unit = &unit.Errors[0]
			}
			return fmt.Errorf("invalid inventory at #%s (%s)", unit.InstanceLocation, unit.KeywordLocation)
		}
		return errors.New("invalid inventory document")
	}
	return nil
}
