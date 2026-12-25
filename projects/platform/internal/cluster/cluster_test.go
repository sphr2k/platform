package cluster

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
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
	data, err := kubeconfig(laboratory(), ca)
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
	path := filepath.Join(t.TempDir(), "test.yaml")
	for range 2 {
		if err := save(path, data); err != nil {
			t.Fatal(err)
		}
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("unsafe permissions")
	}
	if save(path, []byte("different")) == nil {
		t.Fatal("overwrote another kubeconfig")
	}
}
