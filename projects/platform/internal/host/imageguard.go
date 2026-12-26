package host

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	api "github.com/sphr2k/platform/projects/platform/api/v1alpha1"
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
	"go.yaml.in/yaml/v4"
)

// loadPolicy reads the image rules that the cluster uses.
func loadPolicy(root string) (imageguard.Spec, error) {
	data, err := os.ReadFile(filepath.Join(root, "cluster/platform/15-platform-operator/30-imageguard.yaml"))
	if err != nil {
		return imageguard.Spec{}, err
	}
	return parsePolicy(data)
}

func parsePolicy(data []byte) (imageguard.Spec, error) {
	var none imageguard.Spec
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var raw map[string]any
	if err := decoder.Decode(&raw); err != nil {
		return none, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return none, errors.New("expected one policy document")
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return none, err
	}
	var policy api.ImageGuardPolicy
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(&policy); err != nil {
		return none, err
	}
	if policy.APIVersion != "platform.sphr2k.io/v1alpha1" || policy.Kind != "ImageGuardPolicy" || policy.Name != "default" || policy.Namespace != "" {
		return none, errors.New("expected cluster ImageGuardPolicy/default")
	}
	return policy.Spec.Policy(), nil
}

// compileSeed renders the policy for the first start, before the operator runs.
func compileSeed(spec imageguard.Spec) ([]byte, error) {
	s, err := imageguard.New(spec, 1)
	if err != nil {
		return nil, err
	}
	return json.Marshal(s)
}
