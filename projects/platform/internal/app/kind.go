// Package app renders and publishes the apps of the homelab and reports what
// Argo CD made of them.
package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/pflag"
	"github.com/sphr2k/platform/projects/platform/internal/gitops"
	"github.com/sphr2k/platform/projects/platform/internal/host"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
)

type kind struct {
	source             *host.Source
	allowMassDeletions bool
}

func NewKind(source *host.Source) resource.Kind { return &kind{source: source} }

func (k *kind) Info() resource.Info {
	return resource.Info{
		Name: "app", Plural: "apps", Short: "The components below cluster/, one Argo CD Application each",
		Columns:  []string{"SYNC", "HEALTH", "SCOPE", "WAVE", "NAMESPACE"},
		Wide:     []string{"REVISION"},
		Artifact: "manifests", ArtifactShort: "Render the manifests into a new directory",
		PlanFlags: func(flags *pflag.FlagSet) {
			flags.BoolVar(&k.allowMassDeletions, "allow-mass-deletions", false, "Accept a plan that deletes many files")
		},
	}
}

func (k *kind) renderer() gitops.Renderer { return gitops.Renderer{RepoRoot: k.source.Root} }

func (k *kind) Names() ([]string, error) {
	components, err := k.renderer().Components()
	if err != nil {
		return nil, err
	}
	names := make([]string, len(components))
	for i, component := range components {
		names[i] = component.Name
	}
	return names, nil
}

// selected returns the components with these names and whether they are all.
func (k *kind) selected(names []string) ([]gitops.Component, bool, error) {
	components, err := k.renderer().Components()
	if err != nil {
		return nil, false, err
	}
	all := len(names) == len(components)
	return slices.DeleteFunc(components, func(c gitops.Component) bool { return !slices.Contains(names, c.Name) }), all, nil
}

func (k *kind) Plan(ctx context.Context, names []string) ([]*resource.Plan, error) {
	inventory, err := k.source.Inventory()
	if err != nil {
		return nil, err
	}
	components, all, err := k.selected(names)
	if err != nil {
		return nil, err
	}
	operation := gitops.Operation{
		RepoRoot: k.source.Root, GitOpsCheckout: k.source.GitOpsCheckout(), Renderer: k.renderer(),
		GitOpsRevision: inventory.Cluster.GitOps.Revision, KubernetesVersion: inventory.Platform.Kubernetes.Version,
		AllowMassDeletions: k.allowMassDeletions, SyncLocalCheckout: !hosted(),
	}
	name := "apps"
	if !all {
		operation.Only, name = components, strings.Join(names, ", ")
	}
	prepared, err := operation.Prepare(ctx)
	if err != nil {
		return nil, err
	}
	plan := &resource.Plan{
		Name: name, Close: prepared.Close, Workspace: prepared.Workspace(), Blocked: prepared.ChangeSet.Blocked,
		Context: []resource.Field{
			{Name: "repository", Value: resource.Text(inventory.Cluster.GitOps.Repository + "@" + inventory.Cluster.GitOps.Revision)},
			{Name: "published", Value: resource.Textf("%.12s", prepared.Baseline())},
		},
	}
	if plan.Changes, err = changes(ctx, prepared); err != nil {
		return nil, errors.Join(err, prepared.Close())
	}
	if deleted := prepared.ChangeSet.Deleted; deleted > 0 {
		plan.Risks = append(plan.Risks, fmt.Sprintf("%d files disappear, and Argo CD deletes what they describe", deleted))
	}
	if unchecked := prepared.Render.Unchecked; len(unchecked) > 0 && len(plan.Changes) > 0 {
		plan.Notes = append(plan.Notes, "not validated, no schema: "+strings.Join(unchecked, ", "))
	}
	if len(plan.Changes) == 0 {
		return []*resource.Plan{plan}, nil
	}
	var published gitops.PlanResult
	plan.Steps = []resource.Step{
		{Name: "Publish to " + inventory.Cluster.GitOps.Revision, Run: func(ctx context.Context) (err error) {
			published, err = operation.Publish(ctx, prepared)
			return err
		}},
		{Name: "Ask Argo CD to refresh", Run: func(ctx context.Context) error {
			return k.refresh(ctx, inventory, gitops.RefreshTargets(published.Render, published.ChangeSet))
		}},
	}
	plan.Result = func() []resource.Field {
		return []resource.Field{{Name: "commit", Value: resource.Textf("%.12s", published.Commit)}}
	}
	return []*resource.Plan{plan}, nil
}

// changes groups the changed files by app.
func changes(ctx context.Context, prepared *gitops.PreparedPlan) ([]resource.Change, error) {
	lines, err := prepared.Lines(ctx)
	if err != nil {
		return nil, err
	}
	const list = "list of apps"
	owners := map[string]string{"rendered/platform/argocd-apps": list, ".": list}
	for _, component := range prepared.Render.Components {
		owners[component.Path()] = component.Name
	}
	width := 0
	for _, line := range prepared.ChangeSet.Paths {
		width = max(width, len(filepath.Base(line)))
	}
	byOwner := map[string]*resource.Change{}
	var order []string
	for _, line := range prepared.ChangeSet.Paths {
		status, path, _ := strings.Cut(line, "\t")
		directory, name := filepath.Split(path)
		directory = filepath.Clean(directory)
		owner := owners[directory]
		if owner == "" {
			// Its source directory is gone.
			_, owner, _ = strings.Cut(filepath.Base(directory), "-")
		}
		change := byOwner[owner]
		if change == nil {
			action := map[string]string{"A": resource.Create, "D": resource.Delete}[status]
			change = &resource.Change{Target: owner, Action: action}
			byOwner[owner], order = change, append(order, owner)
		}
		mark := map[string]string{"A": "+", "D": "−", "M": "~"}[status]
		if own := map[string]string{"A": resource.Create, "D": resource.Delete}[status]; own == "" || own != change.Action {
			change.Action = resource.Update
		}
		change.Details = append(change.Details, fmt.Sprintf("%s %-*s  %s", mark, width, name, lines[path]))
	}
	result := make([]resource.Change, len(order))
	for i, owner := range order {
		result[i] = *byOwner[owner]
	}
	return result, nil
}

// refresh saves the wait for the next poll. The publication counts without it.
func (k *kind) refresh(ctx context.Context, inventory host.Inventory, names []string) error {
	config, err := k.source.REST(inventory)
	if err != nil {
		return resource.Skipped("Argo CD looks by itself every few minutes: " + err.Error())
	}
	client, err := dynamic.NewForConfig(config)
	if err != nil {
		return err
	}
	patch := []byte(`{"metadata":{"annotations":{"argocd.argoproj.io/refresh":"normal"}}}`)
	for _, name := range names {
		if _, err := client.Resource(applications).Namespace("argocd").Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
			return resource.Skipped("Argo CD looks by itself every few minutes: " + err.Error())
		}
	}
	return nil
}

// hosted runners start from a fresh checkout, only local ones need an update.
func hosted() bool {
	value := strings.ToLower(os.Getenv("CI"))
	return value == "true" || value == "1"
}

func (k *kind) Export(ctx context.Context, names []string, to string) ([]string, error) {
	inventory, err := k.source.Inventory()
	if err != nil {
		return nil, err
	}
	components, all, err := k.selected(names)
	if err != nil {
		return nil, err
	}
	if to == "" {
		to = "manifests"
	}
	if err := os.Mkdir(to, 0o700); err != nil {
		return nil, err
	}
	options := gitops.RenderOptions{Output: to, KubernetesVersion: inventory.Platform.Kubernetes.Version}
	if all {
		_, err := k.renderer().Render(ctx, options)
		return []string{to}, err
	}
	temporary, err := os.MkdirTemp("", "platformctl-render-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(temporary)
	options.Output = temporary
	if _, err := k.renderer().Render(ctx, options); err != nil {
		return nil, err
	}
	for _, component := range components {
		if err := os.CopyFS(filepath.Join(to, component.Path()), os.DirFS(filepath.Join(temporary, component.Path()))); err != nil {
			return nil, err
		}
	}
	return []string{to}, nil
}
