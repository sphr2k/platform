package gitops

import (
	"bytes"

	"gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/krusty"
	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/filesys"
)

// patches uses the Helmfile format. Kustomize applies them.
type patches struct {
	StrategicMerge []map[string]any `yaml:"strategicMergePatches"`
	JSON           []struct {
		Target map[string]string `yaml:"target"`
		Patch  []map[string]any  `yaml:"patch"`
	} `yaml:"jsonPatches"`
}

func (p patches) apply(objects []map[string]any) ([]map[string]any, error) {
	if len(p.StrategicMerge)+len(p.JSON) == 0 {
		return objects, nil
	}
	var entries []map[string]any
	for _, patch := range p.StrategicMerge {
		content, err := yaml.Marshal(patch)
		if err != nil {
			return nil, err
		}
		entries = append(entries, map[string]any{"patch": string(content)})
	}
	for _, patch := range p.JSON {
		content, err := yaml.Marshal(patch.Patch)
		if err != nil {
			return nil, err
		}
		entries = append(entries, map[string]any{"target": patch.Target, "patch": string(content)})
	}
	kustomization, err := yaml.Marshal(map[string]any{"resources": []string{"objects.yaml"}, "patches": entries})
	if err != nil {
		return nil, err
	}
	var content bytes.Buffer
	encoder := yaml.NewEncoder(&content)
	for _, object := range objects {
		if err := encoder.Encode(object); err != nil {
			return nil, err
		}
	}
	files := filesys.MakeFsInMemory()
	if err := files.WriteFile("objects.yaml", content.Bytes()); err != nil {
		return nil, err
	}
	if err := files.WriteFile("kustomization.yaml", kustomization); err != nil {
		return nil, err
	}
	result, err := krusty.MakeKustomizer(&krusty.Options{PluginConfig: types.DisabledPluginConfig()}).Run(files, ".")
	if err != nil {
		return nil, err
	}
	patched, err := result.AsYaml()
	if err != nil {
		return nil, err
	}
	return decodeDocuments(string(patched))
}
