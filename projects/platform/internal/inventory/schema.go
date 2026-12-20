package inventory

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"

	"github.com/santhosh-tekuri/jsonschema/v5"
	"go.yaml.in/yaml/v3"
)

//go:embed platform.schema.json
var schemaSource string

var schema = jsonschema.MustCompileString("platform.schema.json", schemaSource)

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
			for len(v.Causes) > 0 {
				v = v.Causes[0]
			}
			return fmt.Errorf("invalid inventory at #%s (%s)", v.InstanceLocation, v.KeywordLocation)
		}
		return errors.New("invalid inventory document")
	}
	return nil
}
