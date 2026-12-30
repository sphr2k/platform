// Package cluster bootstraps the k3s cluster and reports its state.
package cluster

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/host"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
	"github.com/sphr2k/platform/projects/platform/internal/secretref"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

type kind struct{ source *host.Source }

func NewKind(source *host.Source) resource.Kind { return &kind{source} }

func (k *kind) Info() resource.Info {
	return resource.Info{
		Name: "cluster", Plural: "cluster", Short: "The k3s cluster and its bootstrap", Single: true,
		Columns:  []string{"STATE", "VERSION", "NODES", "APPS"},
		Wide:     []string{"API", "GITOPS"},
		Artifact: "kubeconfig", ArtifactShort: "Write the kubeconfig for the OIDC login",
	}
}

func (k *kind) Names() ([]string, error) {
	inventory, err := k.source.Inventory()
	if err != nil {
		return nil, err
	}
	return []string{inventory.Cluster.Name}, nil
}

func (k *kind) Get(ctx context.Context, _ []string) ([]resource.Object, error) {
	status, err := k.observe(ctx)
	if err != nil {
		return nil, err
	}
	return []resource.Object{status}, nil
}

func (k *kind) Describe(ctx context.Context, names []string) ([]resource.Object, error) {
	return k.Get(ctx, names)
}

func (k *kind) Export(_ context.Context, _ []string, to string) ([]string, error) {
	inventory, err := k.source.Inventory()
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(filepath.Join(k.source.Root, "infrastructure", "server-ca.crt"))
	if err != nil {
		return nil, err
	}
	data, err := kubeconfig(inventory, ca)
	if err != nil {
		return nil, err
	}
	if to == "" {
		if to, err = host.KubeconfigPath(inventory); err != nil {
			return nil, err
		}
	}
	return []string{to}, save(to, data)
}

// administrator reads the access that k3s itself created on a server. Every
// server has one, so the first that answers is enough. It stays in memory.
// Before the handoff no other access exists.
func administrator(inventory host.Inventory, read func(server string) (string, error)) (*rest.Config, error) {
	var problems []string
	for _, machine := range inventory.Machines() {
		if machine.Role != host.Server {
			continue
		}
		raw, err := read(machine.Name)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		config, err := clientcmd.RESTConfigFromKubeConfig([]byte(raw))
		if err != nil {
			problems = append(problems, "the kubeconfig of k3s on "+machine.Name+" is invalid")
			continue
		}
		config.Host = "https://" + inventory.Cluster.API + ":6443"
		return config, nil
	}
	return nil, errors.New(strings.Join(problems, "; "))
}

// kubeconfigOn reads the file that k3s writes when it starts on a server.
func (k *kind) kubeconfigOn(ctx context.Context, inventory host.Inventory, server string) (string, error) {
	run, end, err := k.source.Connect(ctx, inventory, server)
	if err != nil {
		return "", fmt.Errorf("no SSH connection to %s: %w", server, err)
	}
	defer end()
	// Kubernetes has no API for this file, which holds the first access to it. SFTP could read it while
	// all hosts log in as root, but ssh.user may name another user, who would need sudo. The file system
	// of Rig runs cat as well.
	raw, err := run(ctx, "cat /etc/rancher/k3s/k3s.yaml", nil)
	if err != nil {
		return "", fmt.Errorf("k3s has not started on %s, see `platformctl plan host %s`", server, server)
	}
	return raw, nil
}

func (k *kind) Plan(ctx context.Context, _ []string) ([]*resource.Plan, error) {
	inventory, err := k.source.Inventory()
	if err != nil {
		return nil, err
	}
	plan := &resource.Plan{Name: inventory.Cluster.Name}
	plan.Context = append(plan.Context, resource.Field{Name: "api", Value: resource.Text("https://" + inventory.Cluster.API + ":6443")})
	config, err := administrator(inventory, func(server string) (string, error) { return k.kubeconfigOn(ctx, inventory, server) })
	if err != nil {
		plan.Blocked = err.Error()
		return []*resource.Plan{plan}, nil
	}
	api, err := open(config)
	if err != nil {
		return nil, err
	}
	if err := k.compare(ctx, inventory, api, plan); err != nil {
		plan.Blocked = err.Error()
	}
	return []*resource.Plan{plan}, nil
}

func (k *kind) compare(ctx context.Context, inventory host.Inventory, api access, plan *resource.Plan) error {
	target := inventory.Cluster.GitOps
	_, err := api.dynamic.Resource(applications).Namespace(argoNamespace).Get(ctx, rootName, metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	if err == nil {
		plan.Notes = append(plan.Notes, "Argo CD owns the components, use `platformctl plan apps`")
		return planSecrets(ctx, inventory, api, plan, os.LookupEnv)
	}
	commit, files, err := published(ctx, k.source.GitOpsCheckout(), target)
	if err != nil {
		return err
	}
	plan.Context = append(plan.Context, resource.Field{Name: "manifests", Value: resource.Textf("%s@%s, commit %.12s", target.Repository, target.Revision, commit)})
	root, err := rootApplication(files[rootFile], target)
	if err != nil {
		return err
	}
	for _, component := range components {
		installed, err := component.installed(ctx, api)
		if err != nil {
			return err
		}
		if installed {
			continue
		}
		objects, err := manifests(files, component.directory)
		if err != nil {
			return err
		}
		objects, later, err := split(objects, api.mapper)
		if err != nil {
			return err
		}
		change := resource.Change{Target: component.name, Action: resource.Create, Details: []string{fmt.Sprintf("%d manifests", len(objects))}}
		if len(later) > 0 {
			change.Details = append(change.Details, "left to Argo CD: "+strings.Join(later, ", "))
		}
		plan.Change(change, "Install "+component.name, func(ctx context.Context) error { return component.install(ctx, api, objects) })
	}
	if err := planSecrets(ctx, inventory, api, plan, os.LookupEnv); err != nil {
		return err
	}
	workers, err := api.typed.CoreV1().Nodes().List(ctx, metav1.ListOptions{LabelSelector: "platform.sphr2k.io/role=worker"})
	if err != nil {
		return err
	}
	if len(workers.Items) == 0 {
		plan.Risks = append(plan.Risks, "Argo CD runs on workers, but no worker has joined yet")
	}
	plan.Change(resource.Change{Target: "Application " + rootName, Action: resource.Create, Details: []string{"hands the cluster over to Argo CD"}},
		"Hand over to Argo CD", func(ctx context.Context) error { return apply(ctx, api, root) })
	return nil
}

// planSecrets plans the missing bootstrap Secrets, also after the handoff.
func planSecrets(ctx context.Context, inventory host.Inventory, api access, plan *resource.Plan, lookup secretref.Lookup) error {
	for _, credential := range credentials(inventory) {
		state, err := credential.inspect(ctx, api)
		if err != nil {
			return err
		}
		if state != "missing" {
			continue
		}
		raw, err := inventory.Secrets.Providers.Resolve(credential.reference, lookup)
		var missing secretref.MissingError
		var data map[string]string
		if errors.As(err, &missing) {
			plan.Needs = append(plan.Needs, missing.Key)
		} else if err != nil {
			return err
		} else if data, err = credential.parse(raw); err != nil {
			return fmt.Errorf("%s: %w", credential.reference.Ref.Key, err)
		}
		plan.Change(resource.Change{Target: "Secret " + credential.String(), Action: resource.Create, Details: []string{"from " + credential.reference.Ref.Key}},
			"Create Secret "+credential.String(), func(ctx context.Context) error { return credential.create(ctx, api, data) })
	}
	return nil
}
