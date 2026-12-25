package gitops

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
	"sigs.k8s.io/yaml/kyaml"
)

// applicationsDir holds the ApplicationSets that the root Application syncs.
const applicationsDir = "argocd-apps"

// Renderer turns platform.yaml, cluster/ and blocks/ into the GitOps tree.
type Renderer struct {
	RepoRoot string
	Reporter func(RenderEvent)
}

// RenderEvent is a typed, presentation-neutral phase update. CharmCLI owns
// visual treatment; the renderer only reports domain facts.
type RenderEvent struct {
	Section string
	Level   string
	Label   string
	Value   string
}

type RenderOptions struct {
	Output            string
	KubernetesVersion string
}

type RenderResult struct {
	Output     string
	Components []Component
}

// Component is one rendered Argo CD Application.
type Component struct {
	Scope     string
	Name      string
	Namespace string
	Phases    []string
}

func (r Renderer) Render(ctx context.Context, options RenderOptions) (RenderResult, error) {
	if r.RepoRoot == "" || options.Output == "" || options.KubernetesVersion == "" {
		return RenderResult{}, fmt.Errorf("repository root, output, and Kubernetes version are required")
	}
	root, err := filepath.Abs(r.RepoRoot)
	if err != nil {
		return RenderResult{}, fmt.Errorf("resolve repository root: %w", err)
	}
	started := time.Now()
	r.report("info", "rendering cluster", "Kubernetes "+options.KubernetesVersion)
	content, err := os.ReadFile(filepath.Join(root, "platform.yaml"))
	if err != nil {
		return RenderResult{}, err
	}
	var platformDocument yaml.Node
	if err := yaml.Unmarshal(content, &platformDocument); err != nil {
		return RenderResult{}, fmt.Errorf("platform.yaml: %w", err)
	}
	if len(platformDocument.Content) == 0 {
		return RenderResult{}, fmt.Errorf("platform.yaml is empty")
	}
	platform, err := decodeMapping(platformDocument.Content[0])
	if err != nil {
		return RenderResult{}, fmt.Errorf("platform.yaml: %w", err)
	}
	sources, err := loadSources(root, platformDocument.Content[0])
	if err != nil {
		return RenderResult{}, err
	}
	blocks, err := loadBlocks(root, platform, sources)
	if err != nil {
		return RenderResult{}, err
	}
	charts, err := newCharts(root, options.KubernetesVersion)
	if err != nil {
		return RenderResult{}, err
	}

	result := RenderResult{Output: options.Output}
	rendered := map[string][]map[string]any{}
	var all []origin
	for _, item := range sources {
		component := Component{Scope: item.scope, Name: item.dir, Namespace: item.app.Namespace}
		directory := filepath.Join(item.scope, item.dir)
		for _, file := range item.files {
			objects, err := renderFile(ctx, blocks, charts, file, item.app.Namespace)
			if err != nil {
				return RenderResult{}, err
			}
			for _, object := range objects {
				transform(object, item.app.Namespace, file.wave)
				if err := compressUserData(object); err != nil {
					return RenderResult{}, fmt.Errorf("%s: %w", file.path, err)
				}
				all = append(all, origin{file.path, object})
			}
			rendered[directory] = append(rendered[directory], objects...)
			component.Phases = append(component.Phases, file.phase)
		}
		result.Components = append(result.Components, component)
	}
	applications, rootApplication, err := blocks.applications(sources)
	if err != nil {
		return RenderResult{}, err
	}
	rendered[filepath.Join("platform", applicationsDir)] = applications
	result.Components = append(result.Components, Component{Scope: "platform", Name: applicationsDir, Namespace: "argocd"})

	for _, object := range append([]map[string]any{rootApplication}, applications...) {
		all = append(all, origin{"blocks", object})
	}
	unchecked, err := checkSchemas(all)
	if err != nil {
		return RenderResult{}, err
	}
	if len(unchecked) > 0 {
		r.report("info", "kinds without a schema", strings.Join(unchecked, ", "))
	}

	if err := os.RemoveAll(filepath.Join(options.Output, "rendered")); err != nil {
		return RenderResult{}, err
	}
	plurals := crdPlurals(rendered)
	for directory, objects := range rendered {
		if err := writeComponent(filepath.Join(options.Output, "rendered", directory), objects, plurals); err != nil {
			return RenderResult{}, err
		}
	}
	if err := writeKYAML(filepath.Join(options.Output, "root-app.yaml"), []map[string]any{rootApplication}); err != nil {
		return RenderResult{}, err
	}
	r.report("success", "rendered applications", fmt.Sprintf("%d in %s", len(sources), time.Since(started).Round(100*time.Millisecond)))
	return result, nil
}

func (r Renderer) report(level, label, value string) {
	if r.Reporter != nil {
		r.Reporter(RenderEvent{Section: "Render", Level: level, Label: label, Value: value})
	}
}

func renderFile(ctx context.Context, blocks *blocks, charts *charts, file sourceFile, namespace string) ([]map[string]any, error) {
	if file.blocks == nil {
		return file.manifests, nil
	}
	objects, err := blocks.phase(file, namespace)
	if err != nil {
		return nil, err
	}
	objects = append(objects, file.manifests...)
	var fields struct {
		Charts  map[string]chart `yaml:"charts"`
		Patches patches          `yaml:",inline"`
	}
	if err := file.blocks.Decode(&fields); err != nil {
		return nil, fmt.Errorf("%s: %w", file.path, err)
	}
	for name, spec := range fields.Charts {
		chartObjects, err := charts.render(ctx, name, namespace, spec)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file.path, err)
		}
		objects = append(objects, chartObjects...)
	}
	objects, err = fields.Patches.apply(objects)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file.path, err)
	}
	return objects, nil
}

var clusterScopedKinds = map[string]struct{}{
	"APIService": {}, "AppProject": {}, "BackgroundScanSchedule": {}, "CSIDriver": {},
	"ClusterExternalSecret": {}, "ClusterIssuer": {}, "ClusterPolicy": {}, "ClusterRole": {},
	"ClusterRoleBinding": {}, "ClusterSecretStore": {}, "CustomResourceDefinition": {},
	"GatewayClass": {}, "MutatingWebhookConfiguration": {}, "Namespace": {}, "Node": {},
	"PersistentVolume": {}, "PriorityClass": {}, "SecurityProfile": {}, "StorageClass": {},
	"ValidatingAdmissionPolicy": {}, "ValidatingAdmissionPolicyBinding": {}, "ValidatingWebhookConfiguration": {},
}

var builtinPlurals = map[string]string{
	"AppProject": "appprojects", "Application": "applications", "Certificate": "certificates",
	"ClusterExternalSecret": "clusterexternalsecrets", "ClusterIssuer": "clusterissuers",
	"ClusterPolicy": "clusterpolicies", "ClusterRole": "clusterroles", "ClusterRoleBinding": "clusterrolebindings",
	"ClusterSecretStore": "clustersecretstores", "ConfigMap": "configmaps", "CronJob": "cronjobs",
	"CustomResourceDefinition": "customresourcedefinitions", "DaemonSet": "daemonsets", "Deployment": "deployments",
	"Endpoints": "endpoints", "ExternalSecret": "externalsecrets", "Gateway": "gateways", "GatewayClass": "gatewayclasses",
	"HTTPRoute": "httproutes", "Ingress": "ingresses", "Issuer": "issuers", "Job": "jobs", "Namespace": "namespaces",
	"NetworkAttachmentDefinition": "networkattachmentdefinitions", "NetworkPolicy": "networkpolicies", "PersistentVolume": "persistentvolumes",
	"PersistentVolumeClaim": "persistentvolumeclaims", "Pod": "pods", "PodDisruptionBudget": "poddisruptionbudgets",
	"PodMonitor": "podmonitors", "PrometheusRule": "prometheusrules", "Role": "roles", "RoleBinding": "rolebindings",
	"Secret": "secrets", "SecurityProfile": "securityprofiles", "SecurityProfileBinding": "securityprofilebindings",
	"Service": "services", "ServiceAccount": "serviceaccounts", "ServiceMonitor": "servicemonitors", "StatefulSet": "statefulsets",
	"StorageClass": "storageclasses", "ValidatingAdmissionPolicy": "validatingadmissionpolicies",
	"ValidatingAdmissionPolicyBinding": "validatingadmissionpolicybindings", "VerticalPodAutoscaler": "verticalpodautoscalers",
}

func transform(doc map[string]any, namespace string, wave int) {
	metadata := mapping(doc, "metadata")
	for _, field := range []string{"annotations", "labels"} {
		if entries, ok := metadata[field].(map[string]any); ok && len(entries) == 0 {
			delete(metadata, field)
		}
	}
	if namespace != "" {
		if _, clusterScoped := clusterScopedKinds[stringValue(doc["kind"])]; !clusterScoped {
			if stringValue(metadata["namespace"]) == "" {
				metadata["namespace"] = namespace
			}
		}
	}
	annotations := mapping(metadata, "annotations")
	if stringValue(annotations["argocd.argoproj.io/sync-wave"]) == "" {
		annotations["argocd.argoproj.io/sync-wave"] = strconv.Itoa(wave)
	}
	if doc["kind"] == "CustomResourceDefinition" {
		options := strings.Split(stringValue(annotations["argocd.argoproj.io/sync-options"]), ",")
		var kept []string
		for _, option := range options {
			if option != "" && !strings.HasPrefix(option, "ServerSideApply=") && !strings.HasPrefix(option, "Replace=") {
				kept = append(kept, option)
			}
		}
		kept = append(kept, "ServerSideApply=true")
		annotations["argocd.argoproj.io/sync-options"] = strings.Join(kept, ",")
	}
	pruneNulls(doc)
}

func mapping(parent map[string]any, key string) map[string]any {
	if value, ok := parent[key].(map[string]any); ok {
		return value
	}
	value := map[string]any{}
	parent[key] = value
	return value
}

func stringValue(value any) string {
	stringValue, _ := value.(string)
	return stringValue
}

func pruneNulls(value any) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if child == nil {
				delete(typed, key)
				continue
			}
			pruneNulls(child)
		}
	case []any:
		for _, child := range typed {
			pruneNulls(child)
		}
	}
}

func crdPlurals(rendered map[string][]map[string]any) map[string]string {
	plurals := map[string]string{}
	for _, objects := range rendered {
		for _, object := range objects {
			if object["kind"] != "CustomResourceDefinition" {
				continue
			}
			spec, _ := object["spec"].(map[string]any)
			names, _ := spec["names"].(map[string]any)
			if kind, plural := stringValue(names["kind"]), stringValue(names["plural"]); kind != "" && plural != "" {
				plurals[kind] = plural
			}
		}
	}
	return plurals
}

func outputFilename(doc map[string]any, crdPlurals map[string]string) (string, error) {
	kind := stringValue(doc["kind"])
	if kind == "" {
		return "", fmt.Errorf("document is missing kind")
	}
	if plural := builtinPlurals[kind]; plural != "" {
		return plural + ".yaml", nil
	}
	if plural := crdPlurals[kind]; plural != "" {
		return plural + ".yaml", nil
	}
	lower := strings.ToLower(kind)
	if strings.HasSuffix(lower, "s") || strings.HasSuffix(lower, "x") || strings.HasSuffix(lower, "ch") || strings.HasSuffix(lower, "sh") {
		return lower + "es.yaml", nil
	}
	if strings.HasSuffix(lower, "y") && len(lower) > 1 && !strings.ContainsRune("aeiou", rune(lower[len(lower)-2])) {
		return lower[:len(lower)-1] + "ies.yaml", nil
	}
	return lower + "s.yaml", nil
}

// writeComponent writes one file per kind.
func writeComponent(directory string, objects []map[string]any, plurals map[string]string) error {
	byFile := map[string][]map[string]any{}
	for _, object := range objects {
		filename, err := outputFilename(object, plurals)
		if err != nil {
			return err
		}
		byFile[filename] = append(byFile[filename], object)
	}
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	for filename, objects := range byFile {
		sort.Slice(objects, func(i, j int) bool { return documentSortKey(objects[i]) < documentSortKey(objects[j]) })
		if err := writeKYAML(filepath.Join(directory, filename), objects); err != nil {
			return err
		}
	}
	return nil
}

func writeKYAML(path string, objects []map[string]any) error {
	var content bytes.Buffer
	for _, object := range objects {
		if err := (&kyaml.Encoder{}).FromObject(object, &content); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
	}
	return os.WriteFile(path, content.Bytes(), 0o644)
}

func documentSortKey(doc map[string]any) string {
	metadata, _ := doc["metadata"].(map[string]any)
	annotations, _ := metadata["annotations"].(map[string]any)
	wave, _ := strconv.Atoi(stringValue(annotations["argocd.argoproj.io/sync-wave"]))
	return fmt.Sprintf("%08d\x00%s\x00%s\x00%s\x00%s", wave, stringValue(doc["apiVersion"]), stringValue(doc["kind"]), stringValue(metadata["namespace"]), stringValue(metadata["name"]))
}
