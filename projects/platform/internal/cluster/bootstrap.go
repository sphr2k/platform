package cluster

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/inventory"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/wait"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
	"sigs.k8s.io/yaml"
)

const (
	fieldManager = "platform-seed"
	rootFile     = "root-app.yaml"
	rootName     = "homelab-root"
	rootPath     = "rendered/platform/argocd-apps"
)

var applications = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "applications"}

// access is one identity in the cluster.
type access struct {
	typed   kubernetes.Interface
	dynamic dynamic.Interface
	mapper  meta.ResettableRESTMapper
}

func open(config *rest.Config) (access, error) {
	config = rest.CopyConfig(config)
	config.QPS, config.Burst = 50, 100
	typed, err := kubernetes.NewForConfig(config)
	if err != nil {
		return access{}, err
	}
	client, err := dynamic.NewForConfig(config)
	if err != nil {
		return access{}, err
	}
	return access{typed, client, restmapper.NewDeferredDiscoveryRESTMapper(memory.NewMemCacheClient(typed.Discovery()))}, nil
}

// workload is what a component must run before the next one can start.
type workload struct{ kind, namespace, name string }

type component struct {
	name, directory string
	wait            []workload
	// before runs after the namespaces and CRDs of the component exist.
	before func(context.Context, access) error
}

// components lists the bootstrap in its order.
var components = []component{
	{name: "Cilium", directory: "10-cilium", wait: []workload{{"DaemonSet", "kube-system", "cilium"}}},
	{name: "CoreDNS", directory: "10-coredns", wait: []workload{{"DaemonSet", "kube-system", "coredns"}}},
	{name: "Argo CD", directory: "00-argocd", before: ensureRedisSecret, wait: []workload{
		{"Deployment", argoNamespace, "argocd-redis"}, {"Deployment", argoNamespace, "argocd-repo-server"},
		{"Deployment", argoNamespace, "argocd-applicationset-controller"}, {"StatefulSet", argoNamespace, "argocd-application-controller"},
	}},
}

// published reads the bootstrap manifests of the branch that Argo CD follows.
// Local drafts in the checkout never count.
func published(ctx context.Context, checkout string, target inventory.GitOps) (commit string, files map[string][]byte, err error) {
	// go-git v5.19 can read a commit, but not fetch it like the operator: it uses no credential helpers
	// and reads only the host name and port from the SSH configuration.
	git := func(args ...string) ([]byte, error) {
		command := exec.CommandContext(ctx, "git", append([]string{"--no-replace-objects", "-C", checkout}, args...)...)
		var stderr bytes.Buffer
		command.Stderr = &stderr
		out, err := command.Output()
		if err != nil {
			return nil, fmt.Errorf("git %s: %s", args[0], strings.TrimSpace(stderr.String()))
		}
		return out, nil
	}
	origin, err := git("remote", "get-url", "origin")
	if err != nil {
		return "", nil, fmt.Errorf("GitOps checkout %s: %w", checkout, err)
	}
	if strings.TrimSpace(string(origin)) != target.Repository {
		return "", nil, fmt.Errorf("%s is not a clone of %s", checkout, target.Repository)
	}
	if _, err := git("fetch", "--quiet", "origin", "refs/heads/"+target.Revision); err != nil {
		return "", nil, err
	}
	head, err := git("rev-parse", "FETCH_HEAD")
	if err != nil {
		return "", nil, err
	}
	commit = strings.TrimSpace(string(head))
	args := []string{"archive", "--format=tar", commit, rootFile}
	for _, component := range components {
		args = append(args, "rendered/platform/"+component.directory)
	}
	archive, err := git(args...)
	if err != nil {
		return "", nil, err
	}
	files = map[string][]byte{}
	for reader := tar.NewReader(bytes.NewReader(archive)); ; {
		header, err := reader.Next()
		if err == io.EOF {
			return commit, files, nil
		}
		if err != nil {
			return "", nil, err
		}
		if header.Typeflag == tar.TypeReg {
			if files[header.Name], err = io.ReadAll(reader); err != nil {
				return "", nil, err
			}
		}
	}
}

// manifests decodes the files of one component. Namespaces and CRDs come first.
func manifests(files map[string][]byte, directory string) ([]*unstructured.Unstructured, error) {
	var names []string
	for name := range files {
		if path.Dir(name) == "rendered/platform/"+directory {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var result []*unstructured.Unstructured
	for _, name := range names {
		objects, err := decode(files[name])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		result = append(result, objects...)
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("nothing is published for %s", directory)
	}
	rank := map[string]int{"Namespace": -2, "CustomResourceDefinition": -1}
	slices.SortStableFunc(result, func(a, b *unstructured.Unstructured) int { return rank[a.GetKind()] - rank[b.GetKind()] })
	return result, nil
}

func decode(data []byte) ([]*unstructured.Unstructured, error) {
	var result []*unstructured.Unstructured
	for reader := utilyaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(data))); ; {
		document, err := reader.Read()
		if err == io.EOF {
			return result, nil
		}
		if err != nil {
			return nil, err
		}
		object := &unstructured.Unstructured{}
		if err := yaml.Unmarshal(document, &object.Object); err != nil {
			return nil, err
		}
		if len(object.Object) > 0 {
			result = append(result, object)
		}
	}
}

// split separates the objects that the bootstrap creates from those whose API
// arrives later. The CRDs of the component itself count as present.
func split(objects []*unstructured.Unstructured, mapper meta.RESTMapper) (apply []*unstructured.Unstructured, later []string, err error) {
	own := map[schema.GroupKind]bool{}
	for _, object := range objects {
		if object.GetKind() == "CustomResourceDefinition" {
			group, _, _ := unstructured.NestedString(object.Object, "spec", "group")
			kind, _, _ := unstructured.NestedString(object.Object, "spec", "names", "kind")
			own[schema.GroupKind{Group: group, Kind: kind}] = true
		}
	}
	for _, object := range objects {
		kind := object.GroupVersionKind()
		if !own[kind.GroupKind()] {
			if _, err := mapper.RESTMapping(kind.GroupKind(), kind.Version); meta.IsNoMatchError(err) {
				if !slices.Contains(later, kind.Kind) {
					later = append(later, kind.Kind)
				}
				continue
			} else if err != nil {
				return nil, nil, err
			}
		}
		apply = append(apply, object)
	}
	slices.Sort(later)
	return apply, later, nil
}

func (c component) install(ctx context.Context, api access, objects []*unstructured.Unstructured) error {
	first := 0
	for first < len(objects) && (objects[first].GetKind() == "Namespace" || objects[first].GetKind() == "CustomResourceDefinition") {
		if err := apply(ctx, api, objects[first]); err != nil {
			return err
		}
		first++
	}
	if err := c.ready(ctx, api, objects[:first]); err != nil {
		return err
	}
	for _, object := range objects[first:] {
		if err := apply(ctx, api, object); err != nil {
			return err
		}
	}
	for _, workload := range c.wait {
		err := wait.PollUntilContextCancel(ctx, 2*time.Second, true, func(ctx context.Context) (bool, error) {
			done, err := workload.ready(ctx, api)
			return done, ignoreTransient(err)
		})
		if err != nil {
			return fmt.Errorf("%s %s did not become ready: %w", workload.kind, workload.name, err)
		}
	}
	return nil
}

// ready waits for new APIs before the first object that may use them.
func (c component) ready(ctx context.Context, api access, objects []*unstructured.Unstructured) error {
	for _, object := range objects {
		if object.GetKind() != "CustomResourceDefinition" {
			continue
		}
		definitions := schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}
		err := wait.PollUntilContextTimeout(ctx, time.Second, time.Minute, true, func(ctx context.Context) (bool, error) {
			live, err := api.dynamic.Resource(definitions).Get(ctx, object.GetName(), metav1.GetOptions{})
			if err != nil {
				return false, ignoreTransient(err)
			}
			return condition(live, "Established"), nil
		})
		if err != nil {
			return fmt.Errorf("CRD %s was not established: %w", object.GetName(), err)
		}
	}
	api.mapper.Reset()
	if c.before != nil {
		return c.before(ctx, api)
	}
	return nil
}

func apply(ctx context.Context, api access, object *unstructured.Unstructured) error {
	kind := object.GroupVersionKind()
	mapping, err := api.mapper.RESTMapping(kind.GroupKind(), kind.Version)
	if err != nil {
		return err
	}
	client := dynamic.ResourceInterface(api.dynamic.Resource(mapping.Resource))
	if mapping.Scope.Name() == meta.RESTScopeNameNamespace {
		client = api.dynamic.Resource(mapping.Resource).Namespace(object.GetNamespace())
	}
	if _, err := client.Apply(ctx, object.GetName(), object, metav1.ApplyOptions{FieldManager: fieldManager}); err != nil {
		if kind.Kind == "Secret" {
			return fmt.Errorf("the API refused the Secret %s: %s", object.GetName(), apierrors.ReasonForError(err))
		}
		return fmt.Errorf("%s %s: %w", kind.Kind, object.GetName(), err)
	}
	return nil
}

func (w workload) ready(ctx context.Context, api access) (bool, error) {
	apps := api.typed.AppsV1()
	switch w.kind {
	case "DaemonSet":
		live, err := apps.DaemonSets(w.namespace).Get(ctx, w.name, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		s := live.Status
		return s.ObservedGeneration >= live.Generation && s.DesiredNumberScheduled > 0 && s.NumberReady == s.DesiredNumberScheduled, nil
	case "Deployment":
		live, err := apps.Deployments(w.namespace).Get(ctx, w.name, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		return live.Status.ObservedGeneration >= live.Generation && live.Status.ReadyReplicas > 0 && live.Status.ReadyReplicas == live.Status.Replicas, nil
	default:
		live, err := apps.StatefulSets(w.namespace).Get(ctx, w.name, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		return live.Status.ObservedGeneration >= live.Generation && live.Status.ReadyReplicas > 0 && live.Status.ReadyReplicas == live.Status.Replicas, nil
	}
}

// installed reports whether the bootstrap finished this component before.
func (c component) installed(ctx context.Context, api access) (bool, error) {
	for _, workload := range c.wait {
		ready, err := workload.ready(ctx, api)
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		if err != nil || !ready {
			return false, err
		}
	}
	return true, nil
}

func ignoreTransient(err error) error {
	if err == nil || apierrors.IsNotFound(err) || apierrors.IsServiceUnavailable(err) || apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err) || apierrors.IsTooManyRequests(err) {
		return nil
	}
	var status apierrors.APIStatus
	if !errors.As(err, &status) {
		return nil // The connection can drop while the network is installed.
	}
	return err
}

func condition(object *unstructured.Unstructured, name string) bool {
	conditions, _, _ := unstructured.NestedSlice(object.Object, "status", "conditions")
	for _, entry := range conditions {
		if c, ok := entry.(map[string]any); ok && c["type"] == name {
			return c["status"] == "True"
		}
	}
	return false
}

// ensureRedisSecret gives Redis a random password once.
func ensureRedisSecret(ctx context.Context, api access) error {
	_, err := api.typed.CoreV1().Secrets(argoNamespace).Get(ctx, "argocd-redis", metav1.GetOptions{})
	if !apierrors.IsNotFound(err) {
		return err
	}
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		return err
	}
	return createSecret(ctx, api, argoNamespace, "argocd-redis", nil, map[string]string{"auth": hex.EncodeToString(password)})
}

// rootApplication accepts only the root of this repository and branch.
func rootApplication(data []byte, target inventory.GitOps) (*unstructured.Unstructured, error) {
	objects, err := decode(data)
	if err != nil {
		return nil, err
	}
	if len(objects) != 1 {
		return nil, errors.New("expected one root Application")
	}
	root := objects[0]
	source := func(field string) string {
		value, _, _ := unstructured.NestedString(root.Object, "spec", "source", field)
		return value
	}
	if root.GetKind() != "Application" || root.GetName() != rootName || root.GetNamespace() != argoNamespace ||
		source("repoURL") != target.Repository || source("targetRevision") != target.Revision || source("path") != rootPath {
		return nil, errors.New("the published root Application does not match the inventory")
	}
	return root, nil
}
