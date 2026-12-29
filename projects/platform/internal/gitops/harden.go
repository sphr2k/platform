package gitops

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"gopkg.in/yaml.v3"
)

// exceptionsFile lists by workload, as Kind/name, the defaults that it cannot meet.
const exceptionsFile = "cluster/pod-hardening-exceptions.yaml"

// hardening is the exceptions by workload.
type hardening map[string][]string

// The names of the defaults in exceptionsFile. The renderer does not set the last one,
// it is only checked in the Homelab repository.
var hardeningDefaults = []string{
	"hostUsers", "runAsNonRoot", "seccompProfile", "readOnlyRootFilesystem", "allowPrivilegeEscalation", "capabilities",
	"controlPlaneToleration",
}

func loadHardening(root string) (hardening, error) {
	content, err := os.ReadFile(filepath.Join(root, exceptionsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var exceptions hardening
	if err := yaml.Unmarshal(content, &exceptions); err != nil {
		return nil, fmt.Errorf("%s: %w", exceptionsFile, err)
	}
	for workload, names := range exceptions {
		for _, name := range names {
			if !slices.Contains(hardeningDefaults, name) {
				return nil, fmt.Errorf("%s: %s: unknown default %q", exceptionsFile, workload, name)
			}
		}
	}
	return exceptions, nil
}

// apply sets the defaults that a workload leaves open. A value of the workload always wins.
func (h hardening) apply(object map[string]any) {
	pod := podSpec(object)
	if pod == nil {
		return
	}
	metadata, _ := object["metadata"].(map[string]any)
	exceptions := h[stringValue(object["kind"])+"/"+stringValue(metadata["name"])]
	set := func(target map[string]any, name string, value any) {
		if target[name] == nil && !slices.Contains(exceptions, name) {
			target[name] = value
		}
	}
	set(pod, "hostUsers", false)
	podContext, _ := pod["securityContext"].(map[string]any)
	for _, list := range []string{"initContainers", "containers"} {
		containers, _ := pod[list].([]any)
		for _, item := range containers {
			container, ok := item.(map[string]any)
			if !ok {
				continue
			}
			own, _ := container["securityContext"].(map[string]any)
			if own["privileged"] == true {
				continue
			}
			if own == nil {
				own = map[string]any{}
			}
			// A container inherits these two from the pod.
			if podContext["runAsNonRoot"] == nil {
				set(own, "runAsNonRoot", true)
			}
			if podContext["seccompProfile"] == nil {
				set(own, "seccompProfile", map[string]any{"type": "RuntimeDefault"})
			}
			set(own, "readOnlyRootFilesystem", true)
			set(own, "allowPrivilegeEscalation", false)
			if capabilities, ok := own["capabilities"].(map[string]any); ok {
				if !slices.Contains(exceptions, "capabilities") && capabilities["drop"] == nil {
					capabilities["drop"] = []any{"ALL"}
				}
			} else {
				set(own, "capabilities", map[string]any{"drop": []any{"ALL"}})
			}
			if len(own) > 0 {
				container["securityContext"] = own
			}
		}
	}
}
