package gitops

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const defaultRenderTimeout = 5 * time.Minute

// Renderer owns the Go-side GitOps rendering pipeline. Kluctl remains an
// external, pinned compiler; all discovery and postprocessing are native Go.
type Renderer struct {
	RepoRoot string
	Kluctl   string
	Reporter func(RenderEvent)
}

// RenderEvent is a typed, presentation-neutral phase update. CharmCLI owns
// visual treatment; compiler and postprocess code only report domain facts.
type RenderEvent struct {
	Section string
	Level   string
	Label   string
	Value   string
}

type RenderOptions struct {
	Target            string
	Output            string
	GitOpsRepo        string
	GitOpsRevision    string
	KubernetesVersion string
}

type RenderResult struct {
	Output     string
	SourceRoot string
	Components []Component
}

func (r Renderer) Render(ctx context.Context, options RenderOptions) (RenderResult, error) {
	if r.RepoRoot == "" || options.Target == "" || options.Output == "" || options.GitOpsRepo == "" || options.KubernetesVersion == "" {
		return RenderResult{}, fmt.Errorf("repository root, target, output, GitOps repository, and Kubernetes version are required")
	}
	root, err := filepath.Abs(r.RepoRoot)
	if err != nil {
		return RenderResult{}, fmt.Errorf("resolve repository root: %w", err)
	}
	r.RepoRoot = root

	r.report(RenderEvent{Section: "Prepare", Level: "info", Label: "target", Value: options.Target})
	if err := lintSourceYAMLKeys(r.RepoRoot); err != nil {
		return RenderResult{}, err
	}
	workspace, err := os.MkdirTemp("", "homelab-kluctl-render-")
	if err != nil {
		return RenderResult{}, err
	}
	if err := os.Chmod(workspace, 0o700); err != nil {
		os.RemoveAll(workspace)
		return RenderResult{}, err
	}
	defer os.RemoveAll(workspace)
	compilerRoot, err := prepareWorkspace(r.RepoRoot, workspace)
	if err != nil {
		return RenderResult{}, err
	}
	compilerOutput := filepath.Join(workspace, "render")
	if err := seedRenderLinks(r.RepoRoot, compilerOutput); err != nil {
		return RenderResult{}, err
	}
	r.report(RenderEvent{Section: "Kluctl", Level: "info", Label: "rendering source", Value: "offline Kubernetes " + options.KubernetesVersion})
	started := time.Now()
	stream := newRenderEventWriter(r.report)
	defer stream.Flush()
	if err := runKluctl(ctx, r.Kluctl, compilerRoot, options.Target, compilerOutput, options.KubernetesVersion, stream); err != nil {
		return RenderResult{}, err
	}
	r.report(RenderEvent{Section: "Kluctl", Level: "success", Label: "external compiler completed", Value: time.Since(started).Round(100 * time.Millisecond).String()})
	if err := os.RemoveAll(filepath.Join(options.Output, "rendered")); err != nil {
		return RenderResult{}, err
	}
	if err := os.Remove(filepath.Join(options.Output, "root-app.yaml")); err != nil && !os.IsNotExist(err) {
		return RenderResult{}, err
	}
	r.report(RenderEvent{Section: "Postprocess", Level: "info", Label: "grouping Kubernetes resources"})
	processed, err := Postprocess(ctx, PostprocessOptions{
		CompilerOutput: compilerOutput,
		SourceRoot:     r.RepoRoot,
		Output:         options.Output,
		GitOpsRepo:     options.GitOpsRepo,
		GitOpsRevision: options.GitOpsRevision,
	})
	if err != nil {
		return RenderResult{}, err
	}
	r.report(RenderEvent{Section: "Postprocess", Level: "success", Label: "rendered applications", Value: fmt.Sprintf("%d component outputs", len(processed.Components))})
	output := options.Output
	if strings.Contains(output, "homelab-gitops-plan-") {
		output = "isolated Git worktree"
	} else if strings.Contains(output, "homelab-gitops-apply-") {
		output = "staged GitOps tree"
	}
	r.report(RenderEvent{Section: "Output", Level: "success", Label: "output written", Value: output})
	return RenderResult{Output: options.Output, SourceRoot: r.RepoRoot, Components: processed.Components}, nil
}

func (r Renderer) report(event RenderEvent) {
	if r.Reporter != nil {
		r.Reporter(event)
	}
}

type renderEventWriter struct {
	report  func(RenderEvent)
	pending string
}

func newRenderEventWriter(report func(RenderEvent)) *renderEventWriter {
	return &renderEventWriter{report: report}
}

func (w *renderEventWriter) Write(content []byte) (int, error) {
	w.pending += string(content)
	for {
		line, rest, found := strings.Cut(w.pending, "\n")
		if !found {
			break
		}
		w.pending = rest
		w.emit(line)
	}
	return len(content), nil
}

func (w *renderEventWriter) Flush() {
	w.emit(w.pending)
	w.pending = ""
}

func (w *renderEventWriter) emit(line string) {
	line = strings.TrimSpace(line)
	if line == "" || w.report == nil {
		return
	}
	w.report(RenderEvent{Section: "Kluctl", Level: kluctlEventLevel(line), Label: line})
}

func kluctlEventLevel(line string) string {
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(lower, "error"), strings.Contains(lower, "failed"):
		return "error"
	case strings.Contains(lower, "warning"), strings.Contains(lower, "outdated"):
		return "warning"
	default:
		return "success"
	}
}

func prepareWorkspace(repoRoot, temporary string) (string, error) {
	workspace := filepath.Join(temporary, "workspace")
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		return "", err
	}
	for _, name := range []string{".kluctl.yaml", "deployment.yaml", "platform.yaml"} {
		if err := copyFile(filepath.Join(repoRoot, name), filepath.Join(workspace, name)); err != nil {
			return "", err
		}
	}
	if err := copyTree(filepath.Join(repoRoot, "kluctl"), filepath.Join(workspace, "kluctl")); err != nil {
		return "", err
	}
	for _, name := range []string{".git", "charts", "vendor"} {
		if err := os.Symlink(filepath.Join(repoRoot, name), filepath.Join(workspace, name)); err != nil {
			return "", err
		}
	}
	return workspace, nil
}

func seedRenderLinks(repoRoot, output string) error {
	for barrier := 0; barrier < 10; barrier++ {
		root := filepath.Join(output, strconv.Itoa(barrier))
		if err := os.MkdirAll(root, 0o700); err != nil {
			return err
		}
		if err := linkOrCopyTree(filepath.Join(repoRoot, "vendor"), filepath.Join(root, "vendor")); err != nil {
			return err
		}
		if err := os.Symlink(filepath.Join(repoRoot, "charts"), filepath.Join(root, "charts")); err != nil && !os.IsExist(err) {
			return err
		}
	}
	return nil
}

func linkOrCopyTree(source, destination string) error {
	return filepath.WalkDir(source, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, relative)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if err := os.Link(path, target); err == nil {
			return nil
		}
		return copyFile(path, target)
	})
}

func copyTree(source, destination string) error {
	return filepath.WalkDir(source, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, relative)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		return copyFile(path, target)
	})
}

func copyFile(source, destination string) error {
	content, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return err
	}
	return os.WriteFile(destination, content, 0o600)
}

// runKluctl executes Kluctl with credentials isolated from the operator's
// Docker credential helpers. Public OCI pulls therefore remain anonymous.
func runKluctl(ctx context.Context, binary, workspace, target, output, kubernetesVersion string, stream io.Writer) error {
	if binary == "" {
		binary = "kluctl"
	}
	if kubernetesVersion == "" {
		return fmt.Errorf("kubernetes version is required for offline render")
	}
	renderContext, cancel := context.WithTimeout(ctx, defaultRenderTimeout)
	defer cancel()
	args := []string{"render", "-t", target, "--render-output-dir", output, "--offline-kubernetes", "--kubernetes-version", kubernetesVersion}
	command := exec.CommandContext(renderContext, binary, args...)
	command.Dir = workspace
	var captured bytes.Buffer
	streamOutput := io.Writer(&captured)
	if stream != nil {
		streamOutput = io.MultiWriter(&captured, stream)
	}
	command.Stdout = streamOutput
	command.Stderr = streamOutput
	return withAnonymousOCIConfig(func(home, dockerConfig, registryConfig string) error {
		command.Env = append(os.Environ(), "HOME="+home, "DOCKER_CONFIG="+dockerConfig, "HELM_REGISTRY_CONFIG="+registryConfig, "HELM_CACHE_HOME="+filepath.Join(home, ".cache", "helm"))
		if err := command.Run(); err != nil {
			return fmt.Errorf("kluctl render: %w: %s", err, strings.TrimSpace(captured.String()))
		}
		return nil
	})
}

func withAnonymousOCIConfig(run func(home, dockerConfig, registryConfig string) error) error {
	home, err := os.MkdirTemp("", "homelab-render-home-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(home)
	dockerConfig := filepath.Join(home, ".docker")
	registryConfig := filepath.Join(home, ".config", "helm", "registry", "config.json")
	if err := os.MkdirAll(filepath.Dir(registryConfig), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(dockerConfig, 0o700); err != nil {
		return err
	}
	for _, path := range []string{filepath.Join(dockerConfig, "config.json"), registryConfig} {
		if err := os.WriteFile(path, []byte("{\"auths\":{}}\n"), 0o600); err != nil {
			return err
		}
	}
	return run(home, dockerConfig, registryConfig)
}
