package gitops

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// PostprocessOptions identifies the compiler output, source metadata, and
// destination tree for a single rendered Kluctl project.
type PostprocessOptions struct {
	CompilerOutput string
	SourceRoot     string
	Output         string
	GitOpsRepo     string
	GitOpsRevision string
}

// PostprocessResult describes the components written to the GitOps tree.
type PostprocessResult struct {
	Components []Component
}

// Component is one rendered scope/component output group.
type Component struct {
	Scope      string
	Name       string
	Namespace  string
	Phases     []string
	SplitPhase string
}

type phase struct {
	scope string
	name  string
	phase string
	path  string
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

// Postprocess turns Kluctl's ordinary YAML render output into the stable
// component-oriented GitOps tree. It never invokes a compiler or mutates source.
func Postprocess(ctx context.Context, options PostprocessOptions) (PostprocessResult, error) {
	if err := ctx.Err(); err != nil {
		return PostprocessResult{}, err
	}
	if options.CompilerOutput == "" || options.SourceRoot == "" || options.Output == "" {
		return PostprocessResult{}, fmt.Errorf("compiler output, source root, and output are required")
	}
	phases, err := findPhases(options.CompilerOutput)
	if err != nil {
		return PostprocessResult{}, err
	}
	if len(phases) == 0 {
		return PostprocessResult{}, fmt.Errorf("kluctl render produced no output")
	}
	plurals, err := discoverCRDPlurals(phases)
	if err != nil {
		return PostprocessResult{}, err
	}
	groups := map[string][]phase{}
	for _, item := range phases {
		groups[item.scope+"\x00"+item.name] = append(groups[item.scope+"\x00"+item.name], item)
	}
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	result := PostprocessResult{}
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return PostprocessResult{}, err
		}
		componentPhases := groups[key]
		if _, _, err := prefixedComponent(componentPhases[0].name); err != nil && componentPhases[0].name != "argocd-apps" {
			return PostprocessResult{}, err
		}
		sort.Slice(componentPhases, func(i, j int) bool {
			return phaseOffset(componentPhases[i].phase) < phaseOffset(componentPhases[j].phase)
		})
		namespace, err := componentNamespace(options.SourceRoot, componentPhases[0].scope, componentPhases[0].name)
		if err != nil {
			return PostprocessResult{}, err
		}
		split, err := splitPhaseNames(options.SourceRoot, componentPhases[0].scope, componentPhases[0].name, componentPhases)
		if err != nil {
			return PostprocessResult{}, err
		}
		jobs := splitRenderJobs(componentPhases, split)
		for _, job := range jobs {
			docsByFile := map[string][]map[string]any{}
			phaseNames := make([]string, 0, len(job.phases))
			for _, item := range job.phases {
				phaseNames = append(phaseNames, item.phase)
				docs, err := phaseDocuments(item.path)
				if err != nil {
					return PostprocessResult{}, err
				}
				for _, doc := range docs {
					transform(doc, namespace, phaseOffset(item.phase))
					if err := compressUserData(doc); err != nil {
						return PostprocessResult{}, err
					}
					filename, err := outputFilename(doc, plurals)
					if err != nil {
						return PostprocessResult{}, err
					}
					docsByFile[filename] = append(docsByFile[filename], doc)
				}
			}
			destination := filepath.Join(options.Output, "rendered", componentPhases[0].scope, componentPhases[0].name)
			if job.splitPhase != "" {
				destination = filepath.Join(destination, job.splitPhase)
			}
			if err := writeDocuments(destination, docsByFile); err != nil {
				return PostprocessResult{}, err
			}
			result.Components = append(result.Components, Component{Scope: componentPhases[0].scope, Name: componentPhases[0].name, Namespace: namespace, Phases: phaseNames, SplitPhase: job.splitPhase})
		}
	}
	if err := writeAppSetDescriptors(options, result.Components); err != nil {
		return PostprocessResult{}, err
	}
	if options.GitOpsRepo != "" {
		if err := writeRootApplication(options); err != nil {
			return PostprocessResult{}, err
		}
	}
	return result, nil
}

type renderJob struct {
	phases     []phase
	splitPhase string
}

func splitRenderJobs(phases []phase, split map[string]struct{}) []renderJob {
	var jobs []renderJob
	var normal []phase
	for _, item := range phases {
		if _, ok := split[item.phase]; ok {
			jobs = append(jobs, renderJob{phases: []phase{item}, splitPhase: item.phase})
		} else {
			normal = append(normal, item)
		}
	}
	if len(normal) > 0 {
		jobs = append([]renderJob{{phases: normal}}, jobs...)
	}
	return jobs
}

func splitPhaseNames(sourceRoot, scope, component string, phases []phase) (map[string]struct{}, error) {
	path := filepath.Join(sourceRoot, "kluctl", scope, component, "application-overrides.yaml")
	content, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var config map[string]any
	if err := yaml.Unmarshal(content, &config); err != nil {
		return nil, err
	}
	render, _ := config["render"].(map[string]any)
	if len(render) == 0 || render["splitApps"] == nil {
		return nil, nil
	}
	known := map[string]struct{}{}
	for _, phase := range phases {
		known[phase.phase] = struct{}{}
	}
	result := map[string]struct{}{}
	switch value := render["splitApps"].(type) {
	case bool:
		if !value {
			return nil, nil
		}
		for name := range known {
			result[name] = struct{}{}
		}
	case []any:
		for _, item := range value {
			name, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("invalid splitApps value in %s", path)
			}
			if _, ok := known[name]; !ok {
				return nil, fmt.Errorf("splitApps phase %q not found in %s", name, path)
			}
			result[name] = struct{}{}
		}
	default:
		return nil, fmt.Errorf("invalid splitApps value in %s", path)
	}
	return result, nil
}

func prefixedComponent(value string) (int, string, error) {
	if len(value) < 4 || value[2] != '-' {
		return 0, "", fmt.Errorf("invalid prefixed component directory %q — expected strict NN-name format", value)
	}
	prefix, err := strconv.Atoi(value[:2])
	if err != nil || value[3:] == "" {
		return 0, "", fmt.Errorf("invalid prefixed component directory %q — expected strict NN-name format", value)
	}
	return prefix, value[3:], nil
}

func findPhases(root string) ([]phase, error) {
	barriers, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("read compiler output: %w", err)
	}
	sort.Slice(barriers, func(i, j int) bool { return barriers[i].Name() < barriers[j].Name() })
	seen := map[string]struct{}{}
	var found []phase
	for _, barrier := range barriers {
		if !barrier.IsDir() {
			continue
		}
		kluctlRoot := filepath.Join(root, barrier.Name(), "kluctl")
		scopes, err := os.ReadDir(kluctlRoot)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, scope := range scopes {
			if !scope.IsDir() {
				continue
			}
			components, err := os.ReadDir(filepath.Join(kluctlRoot, scope.Name()))
			if err != nil {
				return nil, err
			}
			for _, component := range components {
				if !component.IsDir() {
					continue
				}
				phaseDir := filepath.Join(kluctlRoot, scope.Name(), component.Name())
				items, err := os.ReadDir(phaseDir)
				if err != nil {
					return nil, err
				}
				for _, entry := range items {
					if !entry.IsDir() {
						continue
					}
					key := scope.Name() + "\x00" + component.Name() + "\x00" + entry.Name()
					if _, ok := seen[key]; ok {
						continue
					}
					seen[key] = struct{}{}
					found = append(found, phase{scope: scope.Name(), name: component.Name(), phase: entry.Name(), path: filepath.Join(phaseDir, entry.Name())})
				}
			}
		}
	}
	return found, nil
}

func phaseOffset(name string) int {
	prefix := strings.SplitN(name, "-", 2)[0]
	value, err := strconv.Atoi(prefix)
	if err != nil {
		return 0
	}
	return value
}

func phaseDocuments(root string) ([]map[string]any, error) {
	preferred := filepath.Join(root, ".rendered.yml")
	files := []string{preferred}
	if _, err := os.Stat(preferred); os.IsNotExist(err) {
		files = nil
		var compiled []string
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.IsDir() && (strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".yml")) {
				files = append(files, path)
				if entry.Name() == ".rendered.yml" {
					compiled = append(compiled, path)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if len(compiled) > 0 {
			files = compiled
		}
	}
	sort.Strings(files)
	var docs []map[string]any
	for _, path := range files {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		decoder := yaml.NewDecoder(file)
		for {
			var doc map[string]any
			err := decoder.Decode(&doc)
			if err == io.EOF {
				break
			}
			if err != nil {
				file.Close()
				return nil, fmt.Errorf("parse %s: %w", path, err)
			}
			if doc["apiVersion"] != nil && doc["kind"] != nil {
				docs = append(docs, doc)
			}
		}
		file.Close()
	}
	return docs, nil
}

func componentNamespace(sourceRoot, scope, component string) (string, error) {
	path := filepath.Join(sourceRoot, "kluctl", scope, component, "00-namespace", "namespace.yaml")
	content, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(content, &doc); err != nil {
		return "", err
	}
	metadata, _ := doc["metadata"].(map[string]any)
	name, _ := metadata["name"].(string)
	if doc["apiVersion"] != "v1" || doc["kind"] != "Namespace" || name == "" {
		return "", fmt.Errorf("expected Namespace manifest in %s", path)
	}
	return name, nil
}

func transform(doc map[string]any, namespace string, wave int) {
	metadata := mapping(doc, "metadata")
	// Kluctl compiles offline. Argo owns deployed objects, so do not publish
	// compiler tracking metadata. Leave selectors and embedded payloads alone.
	for _, field := range []string{"annotations", "labels"} {
		entries, ok := metadata[field].(map[string]any)
		if !ok {
			continue
		}
		for key := range entries {
			if strings.HasPrefix(key, "kluctl.io/") {
				delete(entries, key)
			}
		}
		if len(entries) == 0 {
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

func discoverCRDPlurals(phases []phase) (map[string]string, error) {
	plurals := map[string]string{}
	for _, item := range phases {
		docs, err := phaseDocuments(item.path)
		if err != nil {
			return nil, err
		}
		for _, doc := range docs {
			if doc["kind"] != "CustomResourceDefinition" {
				continue
			}
			spec, _ := doc["spec"].(map[string]any)
			names, _ := spec["names"].(map[string]any)
			kind, plural := stringValue(names["kind"]), stringValue(names["plural"])
			if kind != "" && plural != "" {
				plurals[kind] = plural
			}
		}
	}
	return plurals, nil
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

func writeDocuments(destination string, byFile map[string][]map[string]any) error {
	filenames := make([]string, 0, len(byFile))
	for filename := range byFile {
		filenames = append(filenames, filename)
	}
	sort.Strings(filenames)
	for _, filename := range filenames {
		docs := byFile[filename]
		sort.Slice(docs, func(i, j int) bool { return documentSortKey(docs[i]) < documentSortKey(docs[j]) })
		path := filepath.Join(destination, filename)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		file, err := os.Create(path)
		if err != nil {
			return err
		}
		encoder := yaml.NewEncoder(file)
		encoder.SetIndent(2)
		for _, doc := range docs {
			if err := encoder.Encode(doc); err != nil {
				file.Close()
				return err
			}
		}
		if err := encoder.Close(); err != nil {
			file.Close()
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
	}
	return nil
}

func documentSortKey(doc map[string]any) string {
	metadata, _ := doc["metadata"].(map[string]any)
	annotations, _ := metadata["annotations"].(map[string]any)
	wave, _ := strconv.Atoi(stringValue(annotations["argocd.argoproj.io/sync-wave"]))
	return fmt.Sprintf("%08d\x00%s\x00%s\x00%s\x00%s", wave, stringValue(doc["apiVersion"]), stringValue(doc["kind"]), stringValue(metadata["namespace"]), stringValue(metadata["name"]))
}

func writeAppSetDescriptors(options PostprocessOptions, components []Component) error {
	baseIgnore, baseSync, err := appDefaults(options.SourceRoot)
	if err != nil {
		return err
	}
	for _, component := range components {
		if component.Scope == "platform" && component.Name == "argocd-apps" {
			continue
		}
		prefix, _, err := prefixedComponent(component.Name)
		if err != nil {
			return err
		}
		appName, appPath, err := componentApplication(options.SourceRoot, component)
		if err != nil {
			return err
		}
		wave := prefix
		if component.Scope == "apps" {
			wave *= 10
		}
		overrides, err := applicationOverrides(filepath.Join(options.SourceRoot, "kluctl", component.Scope, component.Name, "application-overrides.yaml"))
		if err != nil {
			return err
		}
		filename := component.Name + ".yaml"
		if component.SplitPhase != "" {
			filename = component.Name + "-" + component.SplitPhase + ".yaml"
			splitOverrides, err := applicationOverrides(filepath.Join(options.SourceRoot, "kluctl", component.Scope, component.Name, component.SplitPhase, "application-overrides.yaml"))
			if err != nil {
				return err
			}
			if len(splitOverrides.ignoreDifferences) > 0 {
				overrides.ignoreDifferences = splitOverrides.ignoreDifferences
			}
			overrides.syncOptions = mergeUnique(overrides.syncOptions, splitOverrides.syncOptions)
		}
		descriptor := map[string]any{
			"component":  component.Name,
			"appName":    appName,
			"appWave":    wave,
			"appPath":    appPath,
			"appProject": component.Scope,
		}
		if ignored := append(append([]any{}, baseIgnore...), overrides.ignoreDifferences...); len(ignored) > 0 {
			descriptor["ignoreDifferences"] = ignored
		}
		if options := mergeUnique(baseSync, overrides.syncOptions); len(options) > 0 {
			descriptor["syncOptions"] = options
		}
		path := filepath.Join(options.Output, "rendered", "_appset", component.Scope, filename)
		if err := writeSingleDocument(path, descriptor); err != nil {
			return err
		}
	}
	return nil
}

type appOverrides struct {
	applicationName   string
	ignoreDifferences []any
	syncOptions       []string
}

func appDefaults(sourceRoot string) ([]any, []string, error) {
	path := filepath.Join(sourceRoot, "kluctl", "platform", "argocd-apps", "settings.yaml")
	content, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var config map[string]any
	if err := yaml.Unmarshal(content, &config); err != nil {
		return nil, nil, err
	}
	argocd, _ := config["argocdApps"].(map[string]any)
	defaults, _ := argocd["defaults"].(map[string]any)
	ignored, err := mappings(defaults["ignoreDifferences"])
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	sync, err := stringsList(defaults["syncOptions"])
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return ignored, sync, nil
}

func applicationOverrides(path string) (appOverrides, error) {
	content, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return appOverrides{}, nil
	}
	if err != nil {
		return appOverrides{}, err
	}
	var config map[string]any
	if err := yaml.Unmarshal(content, &config); err != nil {
		return appOverrides{}, err
	}
	for key := range config {
		if key != "argo" && key != "render" {
			return appOverrides{}, fmt.Errorf("%s contains unsupported application override key %q", path, key)
		}
	}
	render, _ := config["render"].(map[string]any)
	applicationName, _ := render["applicationName"].(string)
	if applicationName != "" {
		if len(applicationName) > 63 || strings.Trim(applicationName, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" || strings.HasPrefix(applicationName, "-") || strings.HasSuffix(applicationName, "-") {
			return appOverrides{}, fmt.Errorf("%s render.applicationName must be a DNS-compatible label", path)
		}
	}
	argo, _ := config["argo"].(map[string]any)
	for key := range argo {
		if key != "ignoreDifferences" && key != "syncPolicy" {
			return appOverrides{}, fmt.Errorf("%s contains unsupported argo override key %q", path, key)
		}
	}
	ignored, err := mappings(argo["ignoreDifferences"])
	if err != nil {
		return appOverrides{}, fmt.Errorf("%s: %w", path, err)
	}
	syncPolicy, _ := argo["syncPolicy"].(map[string]any)
	sync, err := stringsList(syncPolicy["syncOptions"])
	if err != nil {
		return appOverrides{}, fmt.Errorf("%s: %w", path, err)
	}
	return appOverrides{applicationName: applicationName, ignoreDifferences: ignored, syncOptions: sync}, nil
}

func mappings(value any) ([]any, error) {
	if value == nil {
		return nil, nil
	}
	list, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("must be a list of mappings")
	}
	for _, item := range list {
		if _, ok := item.(map[string]any); !ok {
			return nil, fmt.Errorf("must be a list of mappings")
		}
	}
	return list, nil
}

func stringsList(value any) ([]string, error) {
	if value == nil {
		return nil, nil
	}
	list, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("must be a list of strings")
	}
	result := make([]string, 0, len(list))
	for _, item := range list {
		value, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("must be a list of strings")
		}
		result = append(result, value)
	}
	return result, nil
}

func mergeUnique(base, extra []string) []string {
	seen := map[string]struct{}{}
	var result []string
	for _, value := range append(append([]string{}, base...), extra...) {
		if _, ok := seen[value]; !ok {
			seen[value] = struct{}{}
			result = append(result, value)
		}
	}
	return result
}

func writeRootApplication(options PostprocessOptions) error {
	revision := options.GitOpsRevision
	if revision == "" {
		revision = "main"
	}
	doc := map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "Application",
		"metadata":   map[string]any{"name": "homelab-root", "namespace": "argocd"},
		"spec": map[string]any{
			"project":     "default",
			"source":      map[string]any{"repoURL": options.GitOpsRepo, "targetRevision": revision, "path": "rendered/platform/argocd-apps"},
			"destination": map[string]any{"server": "https://kubernetes.default.svc", "namespace": "argocd"},
			"ignoreDifferences": []any{map[string]any{"group": "argoproj.io", "kind": "Application", "jsonPointers": []any{
				"/metadata/annotations/argocd.argoproj.io~1tracking-id", "/metadata/annotations/kubectl.kubernetes.io~1last-applied-configuration", "/metadata/finalizers", "/operation",
			}}},
			"syncPolicy": map[string]any{"automated": map[string]any{"prune": true, "selfHeal": true}},
		},
	}
	return writeSingleDocument(filepath.Join(options.Output, "root-app.yaml"), doc)
}

func writeSingleDocument(path string, document map[string]any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	content, err := yaml.Marshal(document)
	if err != nil {
		return err
	}
	return os.WriteFile(path, content, 0o644)
}
