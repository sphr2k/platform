package kube

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
)

const (
	// ApplyFieldManager matches Argo CD so bootstrap applies do not steal ownership.
	ApplyFieldManager = "argocd-controller"
	// SeedFieldManager owns imperative secret seeds that Argo should not inherit.
	SeedFieldManager = "homelabctl"
)

// ApplyFile server-side applies every YAML document in a file.
func (c *Client) ApplyFile(ctx context.Context, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return c.ApplyYAML(ctx, data, ApplyFieldManager)
}

// ApplyYAML applies every document in a multi-doc YAML stream.
func (c *Client) ApplyYAML(ctx context.Context, data []byte, fieldManager string) error {
	docs, err := decodeUnstructured(data)
	if err != nil {
		return err
	}
	for _, obj := range docs {
		if err := c.applyObject(ctx, obj, fieldManager); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) applyObject(ctx context.Context, obj *unstructured.Unstructured, fieldManager string) error {
	ri, err := c.resource(obj.GroupVersionKind(), obj.GetNamespace())
	if err != nil {
		return err
	}
	_, err = ri.Apply(ctx, obj.GetName(), obj, metav1.ApplyOptions{
		FieldManager: fieldManager,
		Force:        false,
	})
	if err != nil {
		return fmt.Errorf("apply %s %s/%s: %w", obj.GetKind(), obj.GetNamespace(), obj.GetName(), err)
	}
	return nil
}

func (c *Client) resource(gvk schema.GroupVersionKind, namespace string) (dynamic.ResourceInterface, error) {
	if c.dynamic == nil || c.mapper == nil {
		return nil, fmt.Errorf("dynamic kubernetes client is not configured")
	}
	mapping, err := c.mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
	if err != nil {
		if resetter, ok := c.mapper.(interface{ Reset() }); ok {
			resetter.Reset()
			mapping, err = c.mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
		}
		if err != nil {
			return nil, fmt.Errorf("map %s: %w", gvk.String(), err)
		}
	}
	nri := c.dynamic.Resource(mapping.Resource)
	if mapping.Scope.Name() == meta.RESTScopeNameNamespace {
		if namespace == "" {
			namespace = "default"
		}
		return nri.Namespace(namespace), nil
	}
	return nri, nil
}

func decodeUnstructured(data []byte) ([]*unstructured.Unstructured, error) {
	dec := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	var out []*unstructured.Unstructured
	for {
		var raw map[string]any
		err := dec.Decode(&raw)
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode manifest: %w", err)
		}
		if len(raw) == 0 {
			continue
		}
		obj := &unstructured.Unstructured{Object: raw}
		if obj.GetKind() == "" || obj.GetAPIVersion() == "" {
			continue
		}
		out = append(out, obj)
	}
}

func wellKnown(resource string) (schema.GroupVersionResource, bool, bool) {
	switch strings.ToLower(strings.TrimSpace(resource)) {
	case "namespace", "namespaces", "ns":
		return schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}, false, true
	case "secret", "secrets":
		return schema.GroupVersionResource{Version: "v1", Resource: "secrets"}, true, true
	case "node", "nodes":
		return schema.GroupVersionResource{Version: "v1", Resource: "nodes"}, false, true
	case "pod", "pods":
		return schema.GroupVersionResource{Version: "v1", Resource: "pods"}, true, true
	case "deployment", "deployments", "deploy":
		return schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}, true, true
	case "application", "applications":
		return schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "applications"}, true, true
	case "crd", "customresourcedefinition", "customresourcedefinitions":
		return schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}, false, true
	case "clustersecretstore", "clustersecretstores":
		return schema.GroupVersionResource{Group: "external-secrets.io", Version: "v1", Resource: "clustersecretstores"}, false, true
	case "certificate", "certificates":
		return schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}, true, true
	default:
		return schema.GroupVersionResource{}, false, false
	}
}

func conditionStatus(obj *unstructured.Unstructured, condType string) string {
	conditions, _, _ := unstructured.NestedSlice(obj.Object, "status", "conditions")
	for _, raw := range conditions {
		cond, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if fmt.Sprint(cond["type"]) == condType {
			return fmt.Sprint(cond["status"])
		}
	}
	return ""
}
