package gitops

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
	"helm.sh/helm/v4/pkg/action"
	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/loader"
	"helm.sh/helm/v4/pkg/cli"
	"helm.sh/helm/v4/pkg/registry"
	release "helm.sh/helm/v4/pkg/release/v1"
	"oras.land/oras-go/v2/registry/remote/auth"
)

type chart struct {
	Repo      string         `yaml:"repo"`
	Chart     string         `yaml:"chart"`
	Version   string         `yaml:"version"`
	Path      string         `yaml:"path"`
	SkipCRDs  bool           `yaml:"skipCRDs"`
	HostUsers *bool          `yaml:"hostUsers"`
	Values    map[string]any `yaml:"values"`
}

// charts renders third-party Helm charts without a cluster. Pulls are
// anonymous and kept in the user's cache, since chart versions do not change.
type charts struct {
	root        string
	kubeVersion *common.KubeVersion
	cache       string
	registry    *registry.Client
	settings    *cli.EnvSettings
}

func newCharts(root, kubernetesVersion string) (*charts, error) {
	version, err := common.ParseKubeVersion(kubernetesVersion)
	if err != nil {
		return nil, fmt.Errorf("Kubernetes version %q: %w", kubernetesVersion, err)
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return nil, err
	}
	cache = filepath.Join(cache, "platformctl", "charts")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return nil, err
	}
	// Paths inside the cache keep the user's Helm and registry logins out.
	settings := cli.New()
	settings.RegistryConfig = filepath.Join(cache, "registry.json")
	settings.RepositoryConfig = filepath.Join(cache, "repositories.yaml")
	settings.RepositoryCache = filepath.Join(cache, "repositories")
	settings.ContentCache = filepath.Join(cache, "content")
	// An authorizer without credentials stops Helm from asking Docker's store.
	client, err := registry.NewClient(
		registry.ClientOptCredentialsFile(settings.RegistryConfig),
		registry.ClientOptAuthorizer(auth.Client{Client: &http.Client{Transport: registry.NewTransport(false)}}),
	)
	if err != nil {
		return nil, err
	}
	return &charts{root: root, kubeVersion: version, cache: cache, registry: client, settings: settings}, nil
}

func (c *charts) render(ctx context.Context, name, namespace string, spec chart) ([]map[string]any, error) {
	configuration := action.NewConfiguration()
	configuration.SetLogger(slog.DiscardHandler)
	configuration.RegistryClient = c.registry
	install := action.NewInstall(configuration)
	install.DryRunStrategy = action.DryRunClient
	install.ReleaseName = name
	install.Namespace = namespace
	install.Replace = true
	install.KubeVersion = c.kubeVersion
	install.IncludeCRDs = !spec.SkipCRDs

	path, err := c.locate(install, name, spec)
	if err != nil {
		return nil, fmt.Errorf("chart %s: %w", name, err)
	}
	loaded, err := loader.Load(path)
	if err != nil {
		return nil, fmt.Errorf("chart %s: %w", name, err)
	}
	result, err := install.RunWithContext(ctx, loaded, spec.Values)
	if err != nil {
		return nil, fmt.Errorf("chart %s: %w", name, err)
	}
	rendered, ok := result.(*release.Release)
	if !ok {
		return nil, fmt.Errorf("chart %s: unexpected release type %T", name, result)
	}
	manifests := []string{rendered.Manifest}
	for _, hook := range rendered.Hooks {
		if !isTest(hook) {
			manifests = append(manifests, hook.Manifest)
		}
	}
	var objects []map[string]any
	for _, manifest := range manifests {
		documents, err := decodeDocuments(manifest)
		if err != nil {
			return nil, fmt.Errorf("chart %s: %w", name, err)
		}
		objects = append(objects, documents...)
	}
	if spec.HostUsers != nil {
		for _, object := range objects {
			if pod := podSpec(object); pod != nil && pod["hostUsers"] == nil {
				pod["hostUsers"] = *spec.HostUsers
			}
		}
	}
	return objects, nil
}

func (c *charts) locate(install *action.Install, name string, spec chart) (string, error) {
	if spec.Path != "" {
		return filepath.Join(c.root, spec.Path), nil
	}
	cached := filepath.Join(c.cache, fmt.Sprintf("%x.tgz", sha256.Sum256([]byte(spec.Repo+"\x00"+spec.Chart+"\x00"+name+"\x00"+spec.Version))))
	if _, err := os.Stat(cached); err == nil {
		return cached, nil
	}
	reference := spec.Repo
	install.Version = spec.Version
	if !registry.IsOCI(spec.Repo) {
		install.RepoURL = spec.Repo
		if reference = spec.Chart; reference == "" {
			reference = name
		}
	}
	path, err := install.LocateChart(reference, c.settings)
	if err != nil {
		return "", err
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(cached+".new", content, 0o644); err != nil {
		return "", err
	}
	return cached, os.Rename(cached+".new", cached)
}

func isTest(hook *release.Hook) bool {
	for _, event := range hook.Events {
		if event == release.HookTest {
			return true
		}
	}
	return false
}

func decodeDocuments(manifest string) ([]map[string]any, error) {
	var objects []map[string]any
	decoder := yaml.NewDecoder(strings.NewReader(manifest))
	for {
		var node yaml.Node
		if err := decoder.Decode(&node); err == io.EOF {
			return objects, nil
		} else if err != nil {
			return nil, err
		}
		plainDates(&node)
		var object map[string]any
		if err := node.Decode(&object); err != nil {
			return nil, err
		}
		if object["apiVersion"] != nil && object["kind"] != nil {
			objects = append(objects, object)
		}
	}
}

// podSpec returns the pod spec of a workload, or nil for anything else.
func podSpec(object map[string]any) map[string]any {
	path := []string{"spec", "template", "spec"}
	switch object["kind"] {
	case "Deployment", "StatefulSet", "DaemonSet", "Job":
	case "CronJob":
		path = []string{"spec", "jobTemplate", "spec", "template", "spec"}
	default:
		return nil
	}
	for _, key := range path {
		object, _ = object[key].(map[string]any)
	}
	return object
}
