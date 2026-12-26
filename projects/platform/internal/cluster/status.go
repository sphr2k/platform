package cluster

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/host"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Status is the observed cluster.
type Status struct {
	Name       string            `json:"name"`
	State      string            `json:"state"`
	Problem    string            `json:"problem,omitempty"`
	API        string            `json:"api"`
	Version    string            `json:"version,omitempty"`
	Repository string            `json:"repository"`
	Branch     string            `json:"branch"`
	Nodes      []Node            `json:"nodes"`
	Secrets    map[string]string `json:"bootstrapSecrets,omitempty"`
	Store      string            `json:"secretStore,omitempty"`
	// Root is empty until the bootstrap hands over to Argo CD.
	Root *Application  `json:"rootApplication,omitempty"`
	Apps []Application `json:"applications"`
	tone resource.Tone
}

type Node struct {
	Name    string `json:"name"`
	Role    string `json:"role"`
	Ready   bool   `json:"ready"`
	Version string `json:"version"`
	Runtime string `json:"runtime"`
}

// Application is the state that Argo CD reports.
type Application struct {
	Name     string `json:"name"`
	Sync     string `json:"sync"`
	Health   string `json:"health"`
	Revision string `json:"revision"`
}

func (a Application) good() bool { return a.Sync == "Synced" && a.Health == "Healthy" }

var applicationSets = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "applicationsets"}

var secretStores = schema.GroupVersionResource{Group: "external-secrets.io", Version: "v1", Resource: "clustersecretstores"}

func (k *kind) observe(ctx context.Context) (*Status, error) {
	inventory, err := k.source.Inventory()
	if err != nil {
		return nil, err
	}
	target := inventory.Cluster
	status := &Status{Name: target.Name, API: "https://" + target.API + ":6443", Repository: target.GitOps.Repository, Branch: target.GitOps.Revision, State: "Unknown", tone: resource.Attention}
	config, err := k.source.REST(inventory)
	if err != nil {
		status.Problem = err.Error()
		return status, nil
	}
	api, err := open(config)
	if err != nil {
		return nil, err
	}
	if err := status.read(ctx, inventory, api); err != nil {
		status.Problem = err.Error()
		return status, nil
	}
	status.summarize()
	return status, nil
}

func (s *Status) summarize() {
	s.State, s.tone = "Ready", resource.Good
	switch {
	case slices.ContainsFunc(s.Nodes, func(n Node) bool { return !n.Ready }):
		s.State, s.tone = "Degraded", resource.Bad
	case s.Root == nil:
		s.State, s.tone = "Bootstrapping", resource.Attention
	case !s.Root.good() || len(s.Apps) == 0 || slices.ContainsFunc(s.Apps, func(a Application) bool { return !a.good() }):
		s.State, s.tone = "Progressing", resource.Attention
	}
}

func (s *Status) read(ctx context.Context, inventory host.Inventory, api access) error {
	version, err := api.typed.Discovery().ServerVersion()
	if err != nil {
		return err
	}
	s.Version = version.GitVersion
	nodes, err := api.typed.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	for _, node := range nodes.Items {
		entry := Node{Name: node.Name, Role: host.Worker, Version: node.Status.NodeInfo.KubeletVersion, Runtime: node.Status.NodeInfo.ContainerRuntimeVersion}
		if _, ok := node.Labels["node-role.kubernetes.io/control-plane"]; ok {
			entry.Role = host.ControlPlane
		}
		for _, condition := range node.Status.Conditions {
			if condition.Type == core.NodeReady {
				entry.Ready = condition.Status == core.ConditionTrue
			}
		}
		s.Nodes = append(s.Nodes, entry)
	}
	s.Secrets = map[string]string{}
	for _, credential := range credentials(inventory) {
		state, err := credential.inspect(ctx, api)
		if err != nil {
			state = err.Error()
		}
		s.Secrets[credential.String()] = state
	}
	stores, err := api.dynamic.Resource(secretStores).List(ctx, metav1.ListOptions{})
	if err == nil && len(stores.Items) > 0 {
		s.Store = "Ready"
		for _, store := range stores.Items {
			if !condition(&store, "Ready") {
				s.Store = store.GetName() + " is not ready"
			}
		}
	}
	return s.readApplications(ctx, api)
}

func (s *Status) readApplications(ctx context.Context, api access) error {
	apps, err := Applications(ctx, api.dynamic.Resource(applications).Namespace(argoNamespace))
	if err != nil {
		return err
	}
	declared, err := declaredApplications(ctx, api.dynamic.Resource(applicationSets).Namespace(argoNamespace))
	if err != nil {
		return err
	}
	for _, name := range declared {
		if !slices.ContainsFunc(apps, func(a Application) bool { return a.Name == name }) {
			apps = append(apps, Application{Name: name, Sync: "Missing", Health: "Missing"})
		}
	}
	slices.SortFunc(apps, func(a, b Application) int { return strings.Compare(a.Name, b.Name) })
	for _, app := range apps {
		if app.Name == rootName {
			s.Root = &app
			continue
		}
		s.Apps = append(s.Apps, app)
	}
	return nil
}

type lister interface {
	List(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error)
}

// Applications reads what Argo CD reports. Before its installation there are none.
func Applications(ctx context.Context, client lister) ([]Application, error) {
	list, err := client.List(ctx, metav1.ListOptions{})
	if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var result []Application
	for _, item := range list.Items {
		field := func(path ...string) string {
			value, _, _ := unstructured.NestedString(item.Object, append([]string{"status"}, path...)...)
			return value
		}
		result = append(result, Application{Name: item.GetName(), Sync: field("sync", "status"), Health: field("health", "status"), Revision: field("sync", "revision")})
	}
	slices.SortFunc(result, func(a, b Application) int { return strings.Compare(a.Name, b.Name) })
	return result, nil
}

var elementName = regexp.MustCompile(`^\{\{\s*\.(\w+)\s*\}\}$`)

// declaredApplications names what the ApplicationSets generate, whether it exists yet or not. The root keeps the sets
// themselves up to date. Only list generators are supported: a child that is overlooked would not be reported as missing.
func declaredApplications(ctx context.Context, client lister) ([]string, error) {
	list, err := client.List(ctx, metav1.ListOptions{})
	if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, set := range list.Items {
		template, _, _ := unstructured.NestedString(set.Object, "spec", "template", "metadata", "name")
		field := elementName.FindStringSubmatch(template)
		generators, _, err := unstructured.NestedSlice(set.Object, "spec", "generators")
		if err != nil || field == nil {
			return nil, fmt.Errorf("ApplicationSet %s: unsupported name template or generators", set.GetName())
		}
		for _, entry := range generators {
			generator, _ := entry.(map[string]any)
			elements, exists, err := unstructured.NestedSlice(generator, "list", "elements")
			if err != nil || !exists || len(generator) != 1 {
				return nil, fmt.Errorf("ApplicationSet %s: only list generators are supported", set.GetName())
			}
			for _, element := range elements {
				values, _ := element.(map[string]any)
				name, _ := values[field[1]].(string)
				if name == "" {
					return nil, fmt.Errorf("ApplicationSet %s: an element has no %s", set.GetName(), field[1])
				}
				names = append(names, name)
			}
		}
	}
	return names, nil
}

func (s *Status) View() resource.View {
	ready, good := 0, 0
	for _, node := range s.Nodes {
		if node.Ready {
			ready++
		}
	}
	for _, app := range s.Apps {
		if app.good() {
			good++
		}
	}
	state := resource.Value{Text: s.State, Tone: s.tone}
	view := resource.View{Name: s.Name, Status: state, Problem: s.Problem, Meta: []string{"k3s", s.API}}
	view.Summary = []resource.Value{state, resource.Text(s.Version), {}, {}, resource.Text(s.API), resource.Text(s.Repository + "@" + s.Branch)}
	if s.Problem != "" {
		return view
	}
	view.Meta = append(view.Meta, s.Version)
	view.Summary[2] = part(ready, len(s.Nodes))
	view.Summary[3] = part(good, len(s.Apps))

	nodes := resource.Section{Title: "Nodes", Columns: []string{"NAME", "ROLE", "STATE", "KUBELET", "RUNTIME"}}
	for _, node := range s.Nodes {
		condition := resource.Text("Ready").As(resource.Good)
		if !node.Ready {
			condition = resource.Text("NotReady").As(resource.Bad)
		}
		nodes.Rows = append(nodes.Rows, []resource.Value{resource.Text(node.Name), resource.Text(node.Role), condition, resource.Text(node.Version), resource.Text(node.Runtime)})
	}

	bootstrap := resource.Section{Title: "Bootstrap"}
	for _, name := range slices.Sorted(maps.Keys(s.Secrets)) {
		value := resource.Text("✓ " + s.Secrets[name]).As(resource.Good)
		if text := s.Secrets[name]; text != "unowned" && text != "External Secrets" {
			value = resource.Text("✕ " + text).As(resource.Bad)
		}
		bootstrap.Add(name, value)
	}
	if s.Store != "" {
		value := resource.Text("✓ ready").As(resource.Good)
		if s.Store != "Ready" {
			value = resource.Text("✕ " + s.Store).As(resource.Bad)
		}
		bootstrap.Add("secret store", value)
	}
	handoff := resource.Text("pending, see `platformctl plan cluster`").As(resource.Attention)
	if s.Root != nil {
		handoff = resource.Text("✓ Argo CD").As(resource.Good)
	}
	bootstrap.Add("handoff", handoff)

	gitops := resource.Section{Title: "GitOps"}
	gitops.Add("repository", resource.Text(s.Repository))
	gitops.Add("branch", resource.Text(s.Branch))
	if s.Root != nil {
		gitops.Add("revision", resource.Text(fmt.Sprintf("%.12s", s.Root.Revision)))
		gitops.Add("apps", part(good, len(s.Apps)))
		if !s.Root.good() {
			gitops.Notes = append(gitops.Notes, resource.Text("⚠ "+rootName+": "+s.Root.Sync+", "+s.Root.Health).As(resource.Attention))
		}
		for _, app := range s.Apps {
			if !app.good() {
				gitops.Notes = append(gitops.Notes, resource.Text("⚠ "+app.Name+": "+app.Sync+", "+app.Health).As(resource.Attention))
			}
		}
	}
	view.Sections = []resource.Section{nodes, bootstrap, gitops}
	return view
}

func part(good, all int) resource.Value {
	value := resource.Textf("%d/%d", good, all)
	if good == all && all > 0 {
		return value.As(resource.Good)
	}
	return value.As(resource.Attention)
}
