package host

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"
)

const topologyStage = "89-platform-update.yaml"
const topologyPath = "/etc/platform-update.json"

// Reapply the stage when the live file is missing even if the OEM copy matches.
func (i Inventory) updateTopology(id string, desired []file, run remote) ([]file, bool, error) {
	if i.Platform == nil {
		return desired, false, nil
	}
	for _, f := range desired {
		if f.name == topologyStage {
			return nil, false, fmt.Errorf("reserved OEM stage %s", topologyStage)
		}
	}
	data, err := i.updateConfig(id)
	if err != nil {
		return nil, false, err
	}
	entry := map[string]any{"path": topologyPath, "permissions": 384, "content": string(data)}
	stage := map[string]any{"name": "Update topology", "files": []any{entry}}
	raw, err := yaml.Marshal(map[string]any{"stages": map[string]any{"boot": []any{stage}}})
	if err != nil {
		return nil, false, err
	}
	desired = append(slices.Clone(desired), file{topologyStage, append([]byte("#cloud-config\n"), raw...)})
	slices.SortFunc(desired, func(a, b file) int { return strings.Compare(a.name, b.name) })
	hash, err := remoteHash(run, topologyPath)
	return desired, hash != fmt.Sprintf("%x  %s", sha256.Sum256(data), topologyPath), err
}

func remoteHash(run remote, path string) (string, error) {
	return run("test ! -L "+path+"; if test -f "+path+"; then sha256sum "+path+"; else echo absent; fi", nil)
}
