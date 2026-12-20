package host

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"

	"github.com/sphr2k/platform/projects/homelabctl/internal/secretref"
	"go.yaml.in/yaml/v3"
)

const cniDir = "rendered/platform/10-cilium/"
const argoDir = "rendered/platform/00-argocd/"

type seeds struct{ cni, namespace, crds, argo, root, token []byte }

func published(ctx context.Context, dir, sha string, t SeedTarget) (seeds, error) {
	var s seeds
	if dir == "" || !regexp.MustCompile("^[a-f0-9]{40}$").MatchString(sha) || t.Revision != "k3s" || !strings.HasPrefix(t.Repository, "https://github.com/") {
		return s, errors.New("expected GitOps checkout, full commit and k3s branch")
	}
	git := func(args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "git", append([]string{"--no-replace-objects", "-C", dir}, args...)...).Output()
	}
	origin, err := git("remote", "get-url", "origin")
	if err != nil || strings.TrimSpace(string(origin)) != t.Repository {
		return s, errors.New("wrong GitOps origin")
	}
	ref, err := git("ls-remote", "--exit-code", "origin", "refs/heads/k3s")
	if err != nil || strings.TrimSpace(string(ref)) != sha+"\trefs/heads/k3s" {
		return s, errors.New("reviewed commit is not the published k3s HEAD")
	}
	load := func(prefix string, names string) ([]byte, error) {
		var b bytes.Buffer
		for _, name := range strings.Fields(names) {
			path := prefix + name + ".yaml"
			data, err := git("show", sha+":"+path)
			if err != nil || len(bytes.TrimSpace(data)) == 0 {
				return nil, fmt.Errorf("missing seed %s", path)
			}
			b.WriteString("---\n")
			b.Write(data)
			b.WriteByte('\n')
		}
		return b.Bytes(), nil
	}
	const common = "serviceaccounts clusterroles clusterrolebindings roles rolebindings configmaps services"
	if s.cni, err = load(cniDir, "namespaces "+common+" daemonsets deployments"); err != nil {
		return s, err
	}
	if s.namespace, err = load(argoDir, "namespaces"); err != nil {
		return s, err
	}
	if s.crds, err = load(argoDir, "customresourcedefinitions"); err != nil {
		return s, err
	}
	if s.argo, err = load(argoDir, common+" secrets networkpolicies deployments statefulsets"); err != nil {
		return s, err
	}
	root, err := git("show", sha+":root-app.yaml")
	if err != nil || !validRoot(root, t) {
		return s, errors.New("unexpected root application")
	}
	s.root = root
	return s, nil
}

func validRoot(data []byte, t SeedTarget) bool {
	var a struct {
		Kind     string
		Metadata struct{ Name, Namespace string }
		Spec     struct {
			Source struct {
				Repo     string `yaml:"repoURL"`
				Revision string `yaml:"targetRevision"`
				Path     string
			}
		}
	}
	d := yaml.NewDecoder(bytes.NewReader(data))
	if d.Decode(&a) != nil || d.Decode(new(any)) != io.EOF {
		return false
	}
	src := a.Spec.Source
	return a.Kind == "Application" && a.Metadata.Name == "homelab-root" && a.Metadata.Namespace == "argocd" && src.Repo == t.Repository && src.Revision == t.Revision && src.Path == "rendered/platform/argocd-apps"
}

func (i Inventory) seedCluster(ctx context.Context, id string, n Node, dir, sha string, apply bool, recovery credentialRecovery, run remote, get secretref.Lookup, out io.Writer) error {
	if n.Role != "server" {
		return errors.New("cluster seeds require the server")
	}
	t := i.Cluster.GitOps
	if err := i.Secrets.Providers.Check(t.Credentials); err != nil {
		return err
	}
	s, err := published(ctx, dir, sha, t)
	if err != nil {
		return err
	}
	if _, err = run(preflight(id, n)+"\nsystemctl is-active --quiet k3s\nk3s kubectl get --raw=/readyz >/dev/null", nil); err != nil {
		return err
	}
	managed, err := run(`crd=$(k3s kubectl get crd applications.argoproj.io --ignore-not-found -o name)
if test -n "$crd"; then k3s kubectl -n argocd get application.argoproj.io homelab-root --ignore-not-found -o name; fi`, nil)
	if err != nil {
		return err
	}
	if recovery.target != "" || recovery.version != "" {
		if managed == "" || !apply {
			return errors.New("credential recovery requires apply after handoff")
		}
		return i.recoverCredential(ctx, recovery, run, get)
	}
	needToken := false
	if i.Cluster.ExternalSecrets != nil {
		for _, name := range []string{"doppler", "repository"} {
			c, err := i.credential(name)
			if err != nil {
				return err
			}
			current, err := c.inspect(run, t.Repository)
			if err != nil {
				return err
			}
			if name == "doppler" {
				needToken = current.version == ""
			}
			fmt.Fprintf(out, "%s/%s: %s\n", c.namespace, c.name, current.state)
		}
	}
	if managed != "" {
		if apply {
			return errors.New("root already exists; use GitOps")
		}
		fmt.Fprintln(out, "Argo already owns this cluster. No changes.")
		return nil
	}
	fmt.Fprintln(out, "Initial seeds: Cilium, Argo CD, root application at", sha)
	if !apply {
		return nil
	}
	raw, err := i.Secrets.Providers.Resolve(ctx, t.Credentials, get)
	if err != nil {
		return err
	}
	if needToken {
		s.token, err = i.Secrets.Providers.Resolve(ctx, i.Cluster.ExternalSecrets.Token, get)
		if err != nil {
			return err
		}
	}
	return installSeeds(run, s, t, raw)
}

func installSeeds(run remote, s seeds, t SeedTarget, raw []byte) error {
	creds, err := repositoryData(raw, t.Repository)
	if err != nil {
		return err
	}
	if s.token != nil && !validServiceToken(s.token) {
		return errors.New("invalid Doppler service token")
	}
	step := func(name, cmd string, input []byte) error {
		if _, err := run(cmd, input); err != nil {
			return fmt.Errorf("seed %s failed", name)
		}
		return nil
	}
	const apply = "k3s kubectl apply --server-side --field-manager=platform-seed -f -"
	for _, phase := range []struct {
		name, command string
		data          []byte
	}{
		{"Cilium", apply, s.cni},
		{"Cilium readiness", "k3s kubectl -n kube-system rollout status ds/cilium --timeout=75s", nil},
		{"namespace", apply, s.namespace},
		{"CRDs", apply, s.crds},
		{"CRD readiness", "k3s kubectl wait --for=condition=Established --timeout=60s crd/applications.argoproj.io crd/applicationsets.argoproj.io crd/appprojects.argoproj.io", nil},
	} {
		if err := step(phase.name, phase.command, phase.data); err != nil {
			return err
		}
	}
	secret := func(name string, values map[string]string, labels map[string]string) error {
		existing, err := run("k3s kubectl -n argocd get secret "+name+" --ignore-not-found -o name", nil)
		if err != nil {
			return err
		}
		if existing != "" {
			if existing != "secret/"+name {
				return errors.New("unexpected secret lookup result")
			}
			return nil
		}
		b, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]any{"name": name, "namespace": "argocd", "labels": labels}, "stringData": values})
		if err != nil {
			return err
		}
		return step(name, "k3s kubectl create -f -", b)
	}
	if s.token != nil {
		if err := ensureDopplerNamespace(run); err != nil {
			return err
		}
		if err := dopplerSeed.write(run, map[string]string{"token": string(s.token)}, ""); err != nil {
			return err
		}
	}
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		return err
	}
	if err := secret("argocd-redis", map[string]string{"auth": hex.EncodeToString(password)}, nil); err != nil {
		return err
	}
	if err := secret("homelab-gitops", creds, map[string]string{"argocd.argoproj.io/secret-type": "repository"}); err != nil {
		return err
	}
	if err := step("Argo CD", apply, s.argo); err != nil {
		return err
	}
	for _, resource := range []string{"deployment/argocd-redis", "deployment/argocd-repo-server", "deployment/argocd-applicationset-controller", "statefulset/argocd-application-controller"} {
		if err := step(resource, "k3s kubectl -n argocd rollout status "+resource+" --timeout=75s", nil); err != nil {
			return err
		}
	}
	return step("root application", "k3s kubectl create -f -", s.root)
}
