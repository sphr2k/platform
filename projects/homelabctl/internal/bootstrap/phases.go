package bootstrap

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sphr2k/platform/projects/homelabctl/internal/cluster"
)

// ArgoCDCRDs are waited on between applying the Argo CRDs and the Argo
// workload so Application objects are accepted on first apply.
var ArgoCDCRDs = []string{
	"applications.argoproj.io",
	"applicationsets.argoproj.io",
	"appprojects.argoproj.io",
}

const (
	argocdRenderComponent = "rendered/platform/00-argocd"
	argocdServerDeploy    = "argocd-server"
	rootAppName           = "homelab-root"
)

// Runner executes cluster bootstrap phases. Each phase is idempotent: a
// repeat run converges without rotating credentials or replacing healthy
// resources.
type Runner struct {
	Config      *Config
	Kube        Kubectl
	Doppler     DopplerResolver
	Prompt      TokenPrompter
	Render      Renderer
	Validator   TokenValidator
	Interactive bool
	Log         Logger
}

// Renderer abstracts the canonical Go renderer for tests.
type Renderer interface {
	RenderBootstrap(ctx context.Context, target, gitopsRepo, gitopsRevision, kubernetesVersion string) (RenderResult, error)
	Cleanup(workspace string) error
}

// RenderState carries the render output between the render phase and the
// apply phases of one run.
type RenderState struct {
	Result    RenderResult
	workspace string
}

// Run executes the given phases in the canonical order, regardless of the
// order they were provided in. Apply phases need render output; when a
// recovery range excludes the render phase, the renderer runs implicitly so
// `--from-phase install-argo` works standalone.
func (r *Runner) Run(ctx context.Context, phases []cluster.Phase) error {
	wanted := map[cluster.Phase]bool{}
	needsRender := false
	for _, phase := range phases {
		wanted[phase] = true
		if phase == cluster.PhaseSeedDataplane || phase == cluster.PhaseInstallArgo || phase == cluster.PhaseRootApp {
			needsRender = true
		}
	}

	var render *RenderState
	cleanup := func() {
		if render != nil {
			_ = r.Render.Cleanup(render.workspace)
			render = nil
		}
	}
	defer cleanup()

	ensureRender := func() error {
		if render != nil {
			return nil
		}
		state, err := r.phaseRender(ctx)
		if err != nil {
			return err
		}
		render = state
		return nil
	}

	for _, phase := range cluster.OrderedPhases() {
		if phase == cluster.PhaseRender && needsRender && !wanted[phase] {
			// implicit render for recovery ranges; logged inside phaseRender
			if err := ensureRender(); err != nil {
				return fmt.Errorf("phase %s: %w", phase, err)
			}
			continue
		}
		if !wanted[phase] {
			continue
		}
		r.Log.Printf("==> phase: %s", phase)
		var err error
		switch phase {
		case cluster.PhaseSeedDoppler:
			err = SeedDopplerToken(ctx, r.Kube, r.Prompt, r.Validator, r.Interactive, r.Log)
		case cluster.PhaseRender:
			err = ensureRender()
		case cluster.PhaseSeedDataplane:
			err = r.phaseSeedDataplane(ctx, render)
		case cluster.PhaseInstallArgo:
			err = r.phaseInstallArgo(ctx, render)
		case cluster.PhaseRootApp:
			err = r.phaseRootApp(ctx, render)
		case cluster.PhaseVerify:
			err = r.phaseVerify(ctx)
		default:
			err = fmt.Errorf("no implementation for phase %q", phase)
		}
		if err != nil {
			return fmt.Errorf("phase %s: %w", phase, err)
		}
	}
	return nil
}

func (r *Runner) phaseRender(ctx context.Context) (*RenderState, error) {
	r.Log.Printf("==> phase: %s (implicit when skipped)", cluster.PhaseRender)
	result, err := r.Render.RenderBootstrap(ctx, r.Config.Target, r.Config.GitopsRepo, r.Config.GitopsRevision, r.Config.KubernetesVersion)
	if err != nil {
		return nil, err
	}
	return &RenderState{
		Result:    result,
		workspace: filepath.Dir(result.OutputDir),
	}, nil
}

func (r *Runner) phaseSeedDataplane(ctx context.Context, render *RenderState) error {
	crds, err := ApplySeeds(ctx, r.Kube, render.Result.OutputDir, DataplaneSeed, r.Log)
	if err != nil {
		return err
	}
	if err := WaitForCRDs(ctx, r.Kube, crds, r.Config.Timeout, r.Log); err != nil {
		return err
	}
	return nil
}

func (r *Runner) phaseInstallArgo(ctx context.Context, render *RenderState) error {
	componentDir := filepath.Join(render.Result.OutputDir, argocdRenderComponent)

	// Order inside the component: namespace, CRDs, wait, then the rest.
	ordered := []string{"namespaces.yaml", "customresourcedefinitions.yaml"}
	for _, name := range ordered {
		path := filepath.Join(componentDir, name)
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("argo component missing %s", name)
		}
		if err := r.Kube.ApplyFile(ctx, path); err != nil {
			return fmt.Errorf("apply argo %s: %w", name, err)
		}
	}
	r.Log.Printf("waiting for argo cd CRDs")
	if err := WaitForCRDs(ctx, r.Kube, ArgoCDCRDs, r.Config.Timeout, r.Log); err != nil {
		return err
	}

	entries, err := os.ReadDir(componentDir)
	if err != nil {
		return fmt.Errorf("read argo component: %w", err)
	}
	var rest []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == "namespaces.yaml" || name == "customresourcedefinitions.yaml" {
			continue
		}
		if strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml") {
			rest = append(rest, filepath.Join(componentDir, name))
		}
	}
	sort.Strings(rest)
	for _, path := range rest {
		if err := r.Kube.ApplyFile(ctx, path); err != nil {
			return fmt.Errorf("apply argo %s: %w", filepath.Base(path), err)
		}
	}

	return SeedArgoSecrets(ctx, r.Kube, r.Doppler, r.Config.ArgocdNamespace, r.Log)
}

func (r *Runner) phaseRootApp(ctx context.Context, render *RenderState) error {
	r.Log.Printf("applying root app %s", rootAppName)
	if err := r.Kube.ApplyFile(ctx, render.Result.RootApp); err != nil {
		return fmt.Errorf("apply root app: %w", err)
	}
	return nil
}

// phaseVerify checks bootstrap API objects and, only when worker nodes are
// registered, waits for the dataplane and Argo to become healthy. On an empty
// BYOH cluster the waits are skipped because controllers cannot schedule.
func (r *Runner) phaseVerify(ctx context.Context) error {
	exists, err := r.Kube.Exists(ctx, "deployment", argocdServerDeploy, r.Config.ArgocdNamespace)
	if err != nil {
		return fmt.Errorf("check argocd-server: %w", err)
	}
	if !exists {
		return fmt.Errorf("deployment %s/%s not found", r.Config.ArgocdNamespace, argocdServerDeploy)
	}
	exists, err = r.Kube.Exists(ctx, "application", rootAppName, r.Config.ArgocdNamespace)
	if err != nil {
		return fmt.Errorf("check root app: %w", err)
	}
	if !exists {
		return fmt.Errorf("application %s/%s not found", r.Config.ArgocdNamespace, rootAppName)
	}

	nodes, err := r.Kube.NodeCount(ctx)
	if err != nil {
		return fmt.Errorf("list nodes: %w", err)
	}
	if nodes == 0 {
		r.Log.Printf("no worker nodes registered; skipping dataplane and argo health waits")
		return nil
	}

	r.Log.Printf("%d worker node(s) registered; verifying dataplane and argo health", nodes)
	if err := r.Kube.RolloutStatus(ctx, r.Config.ArgocdNamespace, argocdServerDeploy, r.Config.Timeout); err != nil {
		return fmt.Errorf("argocd-server rollout: %w", err)
	}
	ready, err := r.Kube.ClusterSecretStoreReady(ctx, "doppler")
	if err != nil {
		return fmt.Errorf("doppler clustersecretstore: %w", err)
	}
	if !ready {
		return fmt.Errorf("doppler ClusterSecretStore is not Ready")
	}
	certsReady, err := r.Kube.CertificatesReady(ctx)
	if err != nil {
		return fmt.Errorf("certificates: %w", err)
	}
	if !certsReady {
		return fmt.Errorf("required Certificates are not Ready")
	}
	for _, name := range r.Config.NodeNames {
		if cilium, err := r.Kube.IsCiliumReady(ctx, name); err != nil || !cilium {
			return fmt.Errorf("cilium is not Ready on %s: %w", name, err)
		}
	}
	healthy, err := r.Kube.ApplicationHealthy(ctx, r.Config.ArgocdNamespace, rootAppName)
	if err != nil {
		return fmt.Errorf("root application: %w", err)
	}
	if !healthy {
		return fmt.Errorf("application %s/%s is not Synced/Healthy", r.Config.ArgocdNamespace, rootAppName)
	}
	return nil
}
