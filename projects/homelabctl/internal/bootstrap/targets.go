package bootstrap

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Targets reads the Kluctl project metadata homelabctl needs for target
// selection and expected kubeconfig contexts.
type Targets struct {
	repoRoot string
}

func NewTargets(repoRoot string) Targets {
	return Targets{repoRoot: repoRoot}
}

type kluctlProject struct {
	Targets []struct {
		Name    string `yaml:"name"`
		Context string `yaml:"context"`
	} `yaml:"targets"`
}

// SingleTarget returns the target name when the kluctl project declares
// exactly one target, which is the supported repository state.
func (t Targets) SingleTarget() (string, error) {
	project, err := t.project()
	if err != nil {
		return "", err
	}
	switch len(project.Targets) {
	case 0:
		return "", fmt.Errorf(".kluctl.yaml declares no targets")
	case 1:
		return project.Targets[0].Name, nil
	default:
		names := make([]string, 0, len(project.Targets))
		for _, entry := range project.Targets {
			names = append(names, entry.Name)
		}
		return "", fmt.Errorf(".kluctl.yaml declares multiple targets %v; homelabctl supports exactly one", names)
	}
}

func (t Targets) project() (kluctlProject, error) {
	data, err := os.ReadFile(filepath.Join(t.repoRoot, ".kluctl.yaml"))
	if err != nil {
		return kluctlProject{}, fmt.Errorf("read .kluctl.yaml: %w", err)
	}
	var project kluctlProject
	if err := yaml.Unmarshal(data, &project); err != nil {
		return kluctlProject{}, fmt.Errorf("parse .kluctl.yaml: %w", err)
	}
	return project, nil
}

// ContextFor returns the kubeconfig context declared for the target in
// .kluctl.yaml. An empty string means the project does not pin a context.
func (t Targets) ContextFor(target string) (string, error) {
	project, err := t.project()
	if err != nil {
		return "", err
	}
	for _, entry := range project.Targets {
		if entry.Name == target {
			return entry.Context, nil
		}
	}
	return "", fmt.Errorf("target %q not found in .kluctl.yaml", target)
}
