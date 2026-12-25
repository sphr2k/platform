package app

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/gitops"
	"github.com/sphr2k/platform/projects/platform/internal/host"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

var applications = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "applications"}

// Status is one app with the state that Argo CD reports.
type Status struct {
	Name      string     `json:"name"`
	Scope     string     `json:"scope"`
	Wave      int        `json:"wave"`
	Namespace string     `json:"namespace"`
	Source    string     `json:"source"`
	Files     []string   `json:"files"`
	Sync      string     `json:"sync"`
	Health    string     `json:"health"`
	Revision  string     `json:"revision,omitempty"`
	Synced    string     `json:"syncedAt,omitempty"`
	Message   string     `json:"message,omitempty"`
	Resources []Resource `json:"resources"`
	Images    []string   `json:"images"`
	Problem   string     `json:"problem,omitempty"`
}

type Resource struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Status    string `json:"sync"`
	Health    string `json:"health,omitempty"`
	Message   string `json:"message,omitempty"`
}

// application holds the fields of an Argo CD Application that platformctl shows.
type application struct {
	Status struct {
		Sync           struct{ Status, Revision string }
		Health         struct{ Status, Message string }
		Summary        struct{ Images []string }
		Conditions     []struct{ Type, Message string }
		OperationState struct{ FinishedAt, Phase, Message string } `json:"operationState"`
		Resources      []struct {
			Kind, Namespace, Name, Status string
			Health                        struct{ Status, Message string }
		}
	}
}

func (k *kind) Get(ctx context.Context, names []string) ([]resource.Object, error) {
	inventory, err := k.source.Inventory()
	if err != nil {
		return nil, err
	}
	components, _, err := k.selected(names)
	if err != nil {
		return nil, err
	}
	live, failure := k.live(ctx, inventory)
	result := make([]resource.Object, len(components))
	for i, component := range components {
		status := newStatus(component)
		switch app, ok := live[component.Name]; {
		case failure != nil:
			status.Sync, status.Health, status.Problem = "Unknown", "Unknown", failure.Error()
		case !ok:
			status.Sync, status.Problem = "NotPublished", "no Application in Argo CD, see `platformctl plan apps`"
		default:
			status.read(app)
		}
		result[i] = status
	}
	return result, nil
}

func (k *kind) Describe(ctx context.Context, names []string) ([]resource.Object, error) {
	return k.Get(ctx, names)
}

func (k *kind) live(ctx context.Context, inventory host.Inventory) (map[string]application, error) {
	config, err := k.source.REST(inventory)
	if err != nil {
		return nil, err
	}
	client, err := dynamic.NewForConfig(config)
	if err != nil {
		return nil, err
	}
	list, err := client.Resource(applications).Namespace("argocd").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	result := map[string]application{}
	for _, item := range list.Items {
		data, err := item.MarshalJSON()
		if err != nil {
			return nil, err
		}
		var app application
		if err := json.Unmarshal(data, &app); err != nil {
			return nil, fmt.Errorf("Application %s: %w", item.GetName(), err)
		}
		result[item.GetName()] = app
	}
	return result, nil
}

func newStatus(component gitops.Component) *Status {
	return &Status{
		Name: component.Name, Scope: component.Scope, Wave: component.Wave, Namespace: component.Namespace,
		Source: "cluster/" + component.Scope + "/" + component.Directory, Files: component.Phases,
	}
}

func (s *Status) read(app application) {
	live := app.Status
	s.Sync, s.Health, s.Revision, s.Images = live.Sync.Status, live.Health.Status, live.Sync.Revision, live.Summary.Images
	s.Synced, s.Message = live.OperationState.FinishedAt, live.Health.Message
	if phase := live.OperationState.Phase; phase == "Failed" || phase == "Error" {
		s.Message = live.OperationState.Message
	}
	for _, condition := range live.Conditions {
		if strings.HasSuffix(condition.Type, "Error") {
			s.Message = condition.Message
		}
	}
	for _, r := range live.Resources {
		s.Resources = append(s.Resources, Resource{r.Kind, r.Namespace, r.Name, r.Status, r.Health.Status, r.Health.Message})
	}
}

func (r Resource) good() bool {
	return (r.Status == "Synced" || r.Status == "") && (r.Health == "Healthy" || r.Health == "")
}

func state(text, good string) resource.Value {
	switch text {
	case "":
		return resource.Value{}
	case good:
		return resource.Text(text).As(resource.Good)
	case "Degraded", "Missing":
		return resource.Text(text).As(resource.Bad)
	default:
		return resource.Text(text).As(resource.Attention)
	}
}

func (s *Status) View() resource.View {
	overall := state(s.Health, "Healthy")
	if s.Sync != "Synced" && overall.Tone != resource.Bad {
		overall = state(s.Sync, "Synced")
	}
	view := resource.View{Name: s.Name, Status: overall, Problem: s.Problem, Meta: []string{s.Scope, fmt.Sprintf("wave %d", s.Wave)}}
	if s.Namespace != "" {
		view.Meta = append(view.Meta, s.Namespace)
	}
	view.Summary = []resource.Value{state(s.Sync, "Synced"), state(s.Health, "Healthy"), resource.Text(s.Scope), resource.Textf("%d", s.Wave), resource.Text(s.Namespace), resource.Textf("%.12s", s.Revision)}

	source := resource.Section{Title: "Source"}
	source.Add("directory", resource.Text(s.Source))
	source.Add("files", resource.Text(strings.Join(s.Files, ", ")))
	view.Sections = []resource.Section{source}
	if s.Problem != "" {
		return view
	}

	argo := resource.Section{Title: "Argo CD"}
	argo.Add("sync", state(s.Sync, "Synced"))
	argo.Add("health", state(s.Health, "Healthy"))
	argo.Add("revision", resource.Textf("%.12s", s.Revision))
	if at, err := time.Parse(time.RFC3339, s.Synced); err == nil {
		argo.Add("last sync", resource.Text(host.Age(time.Since(at))+" ago"))
	}
	if s.Message != "" {
		argo.Notes = append(argo.Notes, resource.Text("⚠ "+s.Message).As(resource.Attention))
	}
	view.Sections = append(view.Sections, argo, s.resources())
	if len(s.Images) > 0 {
		images := resource.Section{Title: "Images"}
		for _, image := range s.Images {
			images.Notes = append(images.Notes, resource.Text(image))
		}
		view.Sections = append(view.Sections, images)
	}
	return view
}

// resources counts the kinds and lists only what needs attention.
func (s *Status) resources() resource.Section {
	section := resource.Section{Title: "Resources"}
	counts := map[string]int{}
	var kinds []string
	for _, r := range s.Resources {
		if counts[r.Kind] == 0 {
			kinds = append(kinds, r.Kind)
		}
		counts[r.Kind]++
		if !r.good() {
			if section.Columns == nil {
				section.Columns = []string{"KIND", "NAME", "SYNC", "HEALTH", "MESSAGE"}
			}
			section.Rows = append(section.Rows, []resource.Value{resource.Text(r.Kind), resource.Text(r.Name), state(r.Status, "Synced"), state(r.Health, "Healthy"), resource.Text(r.Message)})
		}
	}
	slices.Sort(kinds)
	for _, kind := range kinds {
		section.Add(kind, resource.Textf("%d", counts[kind]))
	}
	return section
}
