package bootstrap

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"

	"github.com/sphr2k/platform/projects/platform/internal/config"
)

// Targets reads the cluster target and its kubeconfig context from platform.yaml.
type Targets struct {
	repoRoot string
}

func NewTargets(repoRoot string) Targets {
	return Targets{repoRoot: repoRoot}
}

// SingleTarget returns the target name; a repository describes one cluster.
func (t Targets) SingleTarget() (string, error) {
	platform, err := t.platform()
	if err != nil {
		return "", err
	}
	names := slices.Sorted(maps.Keys(platform.Targets))
	if len(names) != 1 {
		return "", fmt.Errorf("platform.yaml declares targets %v; exactly one is supported", names)
	}
	return names[0], nil
}

// ContextFor returns the kubeconfig context declared for the target. An empty
// string means platform.yaml does not pin a context.
func (t Targets) ContextFor(target string) (string, error) {
	platform, err := t.platform()
	if err != nil {
		return "", err
	}
	config, ok := platform.TargetConfig(target)
	if !ok {
		return "", fmt.Errorf("target %q not found in platform.yaml", target)
	}
	return config.Context, nil
}

func (t Targets) platform() (config.Platform, error) {
	return config.LoadFile(filepath.Join(t.repoRoot, "platform.yaml"))
}
