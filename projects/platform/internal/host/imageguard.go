package host

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	api "github.com/sphr2k/platform/projects/platform/api/v1alpha1"
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
	"go.yaml.in/yaml/v4"
)

const seedMarker = "{{ imageguard.snapshot }}"

func renderSeed(root string, template []byte) ([]byte, error) {
	if bytes.Count(template, []byte(seedMarker)) != 1 {
		return nil, errors.New("expected a single ImageGuard seed marker")
	}
	data, err := os.ReadFile(filepath.Join(root, "cluster/platform/15-platform-operator/30-imageguard.yaml"))
	if err != nil {
		return nil, err
	}
	seed, err := compileSeed(data)
	if err != nil {
		return nil, fmt.Errorf("ImageGuard bootstrap: %w", err)
	}
	return bytes.Replace(template, []byte(seedMarker), seed, 1), nil
}

func compileSeed(data []byte) ([]byte, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var raw map[string]any
	if err := decoder.Decode(&raw); err != nil {
		return nil, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("expected one policy document")
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var policy api.ImageGuardPolicy
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(&policy); err != nil {
		return nil, err
	}
	if policy.APIVersion != "platform.sphr2k.io/v1alpha1" || policy.Kind != "ImageGuardPolicy" || policy.Name != "default" || policy.Namespace != "" {
		return nil, errors.New("expected cluster ImageGuardPolicy/default")
	}
	s, err := imageguard.New(policy.Spec.Policy(), 1)
	if err != nil {
		return nil, err
	}
	return json.Marshal(s)
}
