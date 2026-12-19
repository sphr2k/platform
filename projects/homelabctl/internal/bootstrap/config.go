package bootstrap

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

// DopplerResolver abstracts Doppler secret reads so phases can be unit tested
// without the CLI. Implementations must redact secret values in all errors and
// logs.
type DopplerResolver interface {
	GetSecret(ctx context.Context, name string) (string, error)
}

// Config holds all inputs required for cluster bootstrap. It is derived from
// platform.yaml, the active kubeconfig, and the CLI flags; it contains no
// secrets. Secrets are fetched lazily by the phases that need them.
type Config struct {
	Target            string
	KubeconfigPath    string
	PlatformFile      string
	RepoRoot          string
	GitopsRepo        string
	GitopsRevision    string
	KubernetesVersion string
	APIFQDN           string
	ArgocdNamespace   string
	Timeout           time.Duration
	NodeNames         []string
}

// RawConfig contains the CLI-provided inputs before resolution.
type RawConfig struct {
	Target         string
	KubeconfigPath string
	PlatformFile   string
	RepoRoot       string
	Timeout        time.Duration
}

// Well-known names of the bootstrap contract. platform.yaml carries
// no overrides for these today.
const (
	DefaultArgocdNamespace   = "argocd"
	DopplerTokenNamespace    = "external-secrets"
	DopplerTokenSecretName   = "doppler-token"
	ArgoRepoDopplerSecret    = "HOMELAB_GITOPS"
	ArgoRuntimeDopplerSecret = "ARGOCD_CREDENTIALS"
	ArgoRepoSecretName       = "homelab-gitops"
	ArgoRuntimeSecretName    = "argocd-secret"
)

// ResolveConfig loads platform.yaml and builds the bootstrap Config.
// The active kube context is accepted as-is (kubeswitch aliases, Pinniped).
// No Doppler secrets are read here.
func ResolveConfig(raw *RawConfig, targets Targets) (*Config, error) {
	platformFile, err := filepath.Abs(raw.PlatformFile)
	if err != nil {
		return nil, fmt.Errorf("resolve platform file: %w", err)
	}

	platform, err := config.LoadFile(platformFile)
	if err != nil {
		return nil, fmt.Errorf("load platform.yaml: %w", err)
	}

	targetConfig, ok := platform.TargetConfig(raw.Target)
	if !ok {
		return nil, fmt.Errorf("unknown target %q", raw.Target)
	}

	kubeconfigPath := strings.TrimSpace(raw.KubeconfigPath)
	if kubeconfigPath != "" {
		abs, err := filepath.Abs(kubeconfigPath)
		if err != nil {
			return nil, fmt.Errorf("resolve kubeconfig: %w", err)
		}
		if info, err := os.Stat(abs); err != nil || info.IsDir() {
			return nil, fmt.Errorf("kubeconfig not found: %s", abs)
		}
		kubeconfigPath = abs
	}

	gitopsRevision := targetConfig.Gitops.Revision
	if gitopsRevision == "" {
		gitopsRevision = "main"
	}

	if targetConfig.KubernetesVersion == "" {
		return nil, fmt.Errorf("target %q missing kubernetesVersion", raw.Target)
	}

	gitopsRepo := targetConfig.Gitops.Repository
	if gitopsRepo == "" {
		return nil, fmt.Errorf("target %q missing gitops.repository", raw.Target)
	}

	timeout := raw.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}

	var nodeNames []string
	for _, node := range platform.Nodes {
		nodeNames = append(nodeNames, node.Name)
	}

	return &Config{
		Target:            raw.Target,
		KubeconfigPath:    kubeconfigPath,
		PlatformFile:      platformFile,
		RepoRoot:          raw.RepoRoot,
		GitopsRepo:        gitopsRepo,
		GitopsRevision:    gitopsRevision,
		KubernetesVersion: targetConfig.KubernetesVersion,
		APIFQDN:           targetConfig.ControlPlane.APIFQDN,
		ArgocdNamespace:   DefaultArgocdNamespace,
		Timeout:           timeout,
		NodeNames:         nodeNames,
	}, nil
}
