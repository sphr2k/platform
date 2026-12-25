package host

import (
	"fmt"

	"go.yaml.in/yaml/v4"
)

const topologyStage = "89-platform-update.yaml"
const topologyPath = "/etc/platform-update.json"

// topology renders the stage that tells the updater of a host its role. It
// also returns the content of the file that the stage writes.
func (i Inventory) topology(id string, stages []file) (file, []byte, error) {
	for _, f := range stages {
		if f.name == topologyStage {
			return file{}, nil, fmt.Errorf("reserved OEM stage %s", topologyStage)
		}
	}
	data, err := i.updateConfig(id)
	if err != nil {
		return file{}, nil, err
	}
	entry := map[string]any{"path": topologyPath, "permissions": 384, "content": string(data)}
	stage := map[string]any{"name": "Update topology", "files": []any{entry}}
	raw, err := yaml.Marshal(map[string]any{"stages": map[string]any{"boot": []any{stage}}})
	return file{topologyStage, append([]byte("#cloud-config\n"), raw...)}, data, err
}
