package cluster

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/platform/internal/host"
	"github.com/sphr2k/platform/projects/platform/internal/inventory"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
	"github.com/sphr2k/platform/projects/platform/internal/secretref"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/clientcmd"
)

const repository = "https://github.com/example/gitops.git"

func laboratory() host.Inventory {
	var i host.Inventory
	value := func(key string) secretref.Value {
		return secretref.Value{Ref: secretref.Ref{Provider: "test", Key: key}}
	}
	i.Cluster = &inventory.Cluster{Name: "lab", Context: "test", API: "192.168.10.1", ExternalSecrets: &inventory.ExternalSecrets{Token: value("TOKEN")},
		GitOps: inventory.GitOps{Repository: repository, Revision: "main", Credentials: value("REPOSITORY")}}
	i.Secrets.Providers = secretref.Providers{"test": {Type: "doppler", Project: "example", Config: "test"}}
	i.Auth.KubernetesAPI.Issuer, i.Auth.KubernetesAPI.ClientID = "https://example.org", "test-client"
	return i
}

func TestAnyServerGivesAdministrativeAccess(t *testing.T) {
	inventory := laboratory()
	inventory.Hosts.Nodes = map[string]host.Node{"a": {Role: host.Server}, "b": {Role: host.Server}, "c": {Role: host.Agent}}
	const kubeconfig = "clusters: [{name: k, cluster: {server: \"https://127.0.0.1:6443\"}}]\ncontexts: [{name: k, context: {cluster: k, user: k}}]\ncurrent-context: k\nusers: [{name: k, user: {token: test}}]\n"
	var asked []string
	config, err := administrator(inventory, func(server string) (string, error) {
		asked = append(asked, server)
		if server == "a" {
			return "", errors.New("a is off")
		}
		return kubeconfig, nil
	})
	if err != nil || config.Host != "https://192.168.10.1:6443" || !slices.Equal(asked, []string{"a", "b"}) {
		t.Fatal(config, err, asked)
	}
	_, err = administrator(inventory, func(server string) (string, error) { return "", errors.New(server + " is off") })
	if err == nil || err.Error() != "a is off; b is off" {
		t.Fatal(err)
	}
}

func TestMissingBootstrapSecretsAreCreatedOnce(t *testing.T) {
	const token, key = "dp.st.secret-test", "private-test-key"
	values := map[string]string{"TOKEN": token, "REPOSITORY": `{"url":"` + repository + `","type":"git","githubAppID":"1","githubAppInstallationID":"2","githubAppPrivateKey":"` + key + `"}`}
	lookup := func(name string) (string, bool) { value, ok := values[name]; return value, ok }
	client := fake.NewClientset()
	api := access{typed: client, dynamic: dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())}

	plan := &resource.Plan{}
	if err := planSecrets(t.Context(), laboratory(), api, plan, func(string) (string, bool) { return "", false }); err != nil || !slices.Equal(plan.Needs, []string{"TOKEN", "REPOSITORY"}) {
		t.Fatal(plan.Needs, err)
	}
	plan = &resource.Plan{}
	if err := planSecrets(t.Context(), laboratory(), api, plan, lookup); err != nil || len(plan.Changes) != 2 || len(plan.Needs) != 0 {
		t.Fatal(plan, err)
	}
	for _, change := range plan.Changes {
		if text := change.Target + strings.Join(change.Details, ""); strings.Contains(text, token) || strings.Contains(text, key) {
			t.Fatal("the plan shows a secret")
		}
	}
	for _, step := range plan.Steps {
		if err := step.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	secret, err := client.CoreV1().Secrets(argoNamespace).Get(t.Context(), "homelab-gitops", metav1.GetOptions{})
	if err != nil || secret.Labels[repoTypeLabel] != "repository" || secret.StringData["githubAppPrivateKey"] != key || len(secret.OwnerReferences) != 0 {
		t.Fatal(secret, err)
	}
	// The fake API does not convert stringData.
	secret.Data = map[string][]byte{"url": []byte(repository), "type": []byte("git")}
	if _, err := client.CoreV1().Secrets(argoNamespace).Update(t.Context(), secret, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	plan = &resource.Plan{}
	if err := planSecrets(t.Context(), laboratory(), api, plan, lookup); err != nil || len(plan.Changes) != 0 {
		t.Fatal("not converged", plan, err)
	}
	owner := true
	secret.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "other", Controller: &owner}}
	if _, err := client.CoreV1().Secrets(argoNamespace).Update(t.Context(), secret, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := planSecrets(t.Context(), laboratory(), api, &resource.Plan{}, lookup); err == nil {
		t.Fatal("accepted a foreign owner")
	}
}

func TestInvalidSecretBlocksThePlan(t *testing.T) {
	api := access{typed: fake.NewClientset(&core.Namespace{}), dynamic: dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())}
	err := planSecrets(t.Context(), laboratory(), api, &resource.Plan{}, func(string) (string, bool) { return "private value", true })
	if err == nil || strings.Contains(err.Error(), "private value") {
		t.Fatal(err)
	}
}

func git(t *testing.T, directory string, args ...string) {
	t.Helper()
	command := exec.Command("git", append([]string{"-C", directory, "-c", "user.name=Test", "-c", "user.email=test@example.org"}, args...)...)
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
}

func TestPublishedReadsTheRemoteBranch(t *testing.T) {
	remote, checkout := t.TempDir(), filepath.Join(t.TempDir(), "checkout")
	git(t, remote, "init", "-q", "-b", "main")
	write := func(name, content string) {
		path := filepath.Join(remote, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(rootFile, "kind: Application\n")
	write("rendered/platform/10-cilium/daemonsets.yaml", "---\n{\n  kind: \"DaemonSet\",\n}\n---\n{\n  kind: \"Certificate\",\n}\n")
	write("rendered/platform/10-cilium/namespaces.yaml", "kind: Namespace\n")
	write("rendered/platform/10-coredns/services.yaml", "kind: Service\n")
	write("rendered/platform/00-argocd/services.yaml", "kind: Service\n")
	git(t, remote, "add", ".")
	git(t, remote, "commit", "-q", "-m", "one")
	git(t, remote, "clone", "-q", remote, checkout)
	write(rootFile, "kind: Changed\n")
	git(t, remote, "commit", "-q", "-am", "two")
	if err := os.WriteFile(filepath.Join(checkout, rootFile), []byte("draft"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, files, err := published(t.Context(), checkout, inventory.GitOps{Repository: remote, Revision: "main"})
	if err != nil || string(files[rootFile]) != "kind: Changed\n" {
		t.Fatalf("%q %v", files[rootFile], err)
	}
	objects, err := manifests(files, "10-cilium")
	if err != nil || len(objects) != 3 || objects[0].GetKind() != "Namespace" {
		t.Fatal(objects, err)
	}
	if _, _, err := published(t.Context(), checkout, inventory.GitOps{Repository: repository, Revision: "main"}); err == nil {
		t.Fatal("accepted another repository")
	}
}

func TestSplitLeavesUnknownKindsToArgo(t *testing.T) {
	objects, err := decode([]byte(`kind: CustomResourceDefinition
apiVersion: apiextensions.k8s.io/v1
spec: {group: argoproj.io, names: {kind: AppProject}}
---
{apiVersion: argoproj.io/v1alpha1, kind: AppProject}
---
{apiVersion: cert-manager.io/v1, kind: Certificate}
---
{apiVersion: v1, kind: Service}
`))
	if err != nil {
		t.Fatal(err)
	}
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(schema.GroupVersionKind{Version: "v1", Kind: "Service"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition"}, meta.RESTScopeRoot)
	apply, later, err := split(objects, mapper)
	if err != nil || len(apply) != 3 || !slices.Equal(later, []string{"Certificate"}) {
		t.Fatal(len(apply), later, err)
	}
}

func TestRootApplicationMustMatchTheInventory(t *testing.T) {
	target := inventory.GitOps{Repository: repository, Revision: "main"}
	root := `kind: Application
metadata: {name: homelab-root, namespace: argocd}
spec:
  source: {repoURL: ` + repository + `, targetRevision: main, path: rendered/platform/argocd-apps}
`
	if _, err := rootApplication([]byte(root), target); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{root + "---\nkind: Secret\n", strings.Replace(root, "main", "k3s", 1), strings.Replace(root, "example", "other", 1), strings.Replace(root, "argocd-apps", "unrelated", 1)} {
		if _, err := rootApplication([]byte(bad), target); err == nil {
			t.Fatal("accepted an unexpected root")
		}
	}
}

func TestSummaryAgreesWithTheApplications(t *testing.T) {
	type object = map[string]any
	app := func(name, sync, health string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: object{"apiVersion": "argoproj.io/v1alpha1", "kind": "Application",
			"metadata": object{"name": name, "namespace": argoNamespace},
			"status":   object{"sync": object{"status": sync}, "health": object{"status": health}}}}
	}
	set := func(template string, generator object) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: object{"apiVersion": "argoproj.io/v1alpha1", "kind": "ApplicationSet",
			"metadata": object{"name": "apps", "namespace": argoNamespace},
			"spec":     object{"generators": []any{generator}, "template": object{"metadata": object{"name": template}}}}}
	}
	declared := object{"list": object{"elements": []any{object{"name": "dns"}, object{"name": "web"}}}}
	sets := set("{{ .name }}", declared)
	root, dns, web := app(rootName, "Synced", "Healthy"), app("dns", "Synced", "Healthy"), app("web", "Synced", "Healthy")
	for name, test := range map[string]struct {
		objects           []runtime.Object
		state, apps, note string
	}{
		"complete":            {[]runtime.Object{sets, root, dns, web}, "Ready", "2/2", ""},
		"unhealthy root":      {[]runtime.Object{sets, app(rootName, "OutOfSync", "Healthy"), dns, web}, "Progressing", "2/2", rootName + ": OutOfSync"},
		"unhealthy child":     {[]runtime.Object{sets, root, dns, app("web", "Synced", "Degraded")}, "Progressing", "1/2", "web: Synced, Degraded"},
		"missing child":       {[]runtime.Object{sets, root, dns}, "Progressing", "1/2", "web: Missing"},
		"unrelated child":     {[]runtime.Object{sets, root, dns, app("other", "Synced", "Healthy")}, "Progressing", "2/3", "web: Missing"},
		"root alone":          {[]runtime.Object{root}, "Progressing", "0/0", ""},
		"before the handoff":  {nil, "Bootstrapping", "0/0", ""},
		"computed name":       {[]runtime.Object{set("x-{{ .name }}", declared), root}, "", "", ""},
		"combined generator":  {[]runtime.Object{set("{{ .name }}", object{"list": declared["list"], "git": object{}}), root}, "", "", ""},
		"another generator":   {[]runtime.Object{set("{{ .name }}", object{"git": object{}}), root}, "", "", ""},
		"element has no name": {[]runtime.Object{set("{{ .title }}", declared), root}, "", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			kinds := map[schema.GroupVersionResource]string{applications: "ApplicationList", applicationSets: "ApplicationSetList"}
			status := &Status{Nodes: []Node{{Name: "node", Ready: true}}}
			err := status.readApplications(t.Context(), access{dynamic: dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), kinds, test.objects...)})
			if test.state == "" {
				if err == nil {
					t.Fatal("accepted an ApplicationSet that it cannot count")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			status.summarize()
			view := status.View()
			if view.Status.Text != test.state || view.Summary[3].Text != test.apps {
				t.Fatal(view.Status.Text, view.Summary[3].Text)
			}
			var notes []string
			for _, note := range view.Sections[2].Notes {
				notes = append(notes, note.Text)
			}
			if text := strings.Join(notes, "\n"); !strings.Contains(text, test.note) || test.note == "" && text != "" {
				t.Fatal(text)
			}
		})
	}
}

func TestKubeconfigContainsNoSecret(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, public, private)
	if err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if _, err := kubeconfig(laboratory(), append(slices.Clone(ca), ca...)); err == nil {
		t.Fatal("accepted additional PEM data")
	}
	lab := laboratory()
	lab.Cluster.Domain = "lab.example.org"
	lab.Hosts.Nodes = map[string]host.Node{
		"first":  {Role: host.Server, Address: "192.168.10.1"},
		"second": {Role: host.Server, Address: "192.168.10.2"},
		"third":  {Role: host.Agent, Address: "192.168.10.3"},
	}
	data, err := kubeconfig(lab, ca)
	if err != nil {
		t.Fatal(err)
	}
	config, err := clientcmd.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	user := config.AuthInfos["test"]
	if config.CurrentContext != "test" || config.Clusters["test"].Server != "https://192.168.10.1:6443" || user.Token != "" || len(user.ClientKeyData) != 0 || user.Exec == nil ||
		!slices.Contains(user.Exec.Args, "--oidc-client-id=test-client") || !slices.Contains(user.Exec.Args, "--token-cache-storage=keyring") {
		t.Fatalf("%+v", user)
	}
	// The first server has the address of the default, and an agent has no API.
	servers := map[string]string{"test": "https://192.168.10.1:6443", "test-second": "https://192.168.10.2:6443", "test-remote": "https://api.lab.example.org"}
	if len(config.Contexts) != len(servers) || len(config.AuthInfos) != 1 {
		t.Fatalf("%+v", config.Contexts)
	}
	for name, server := range servers {
		context := config.Contexts[name]
		if context == nil || context.Cluster != name || context.AuthInfo != "test" || config.Clusters[name].Server != server ||
			(len(config.Clusters[name].CertificateAuthorityData) == 0) != (name == "test-remote") {
			t.Fatal(name)
		}
	}
	path := filepath.Join(t.TempDir(), "test.yaml")
	for range 2 {
		if err := save(path, data); err != nil {
			t.Fatal(err)
		}
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("unsafe permissions")
	}
	lab.Cluster.API = "192.168.10.9"
	moved, err := kubeconfig(lab, ca)
	if err != nil {
		t.Fatal(err)
	}
	if err := save(path, moved); err != nil {
		t.Fatal("refused to update its own export", err)
	}
	if now, err := os.ReadFile(path); err != nil || !slices.Equal(now, moved) {
		t.Fatal("kept the old export")
	}
	for _, other := range []string{
		"different",
		strings.ReplaceAll(string(moved), "name: test\n", "name: other\n"),
		strings.Replace(string(moved), "  user:\n    exec:", "  user:\n    token: private\n    exec:", 1),
	} {
		if other == string(moved) {
			t.Fatal("the case changes nothing")
		}
		if err := os.WriteFile(path, []byte(other), 0o600); err != nil {
			t.Fatal(err)
		}
		if save(path, moved) == nil {
			t.Fatal("overwrote another kubeconfig")
		}
	}
}
