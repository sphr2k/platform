// Package kube opens the cluster of a kubeconfig.
package kube

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

// Client holds the typed and the dynamic client of one cluster.
type Client struct {
	typed   kubernetes.Interface
	dynamic dynamic.Interface
}

// ResolvePath returns an explicit kubeconfig path, or the first existing file
// from the ambient kubectl loading rules (KUBECONFIG, then ~/.kube/config).
func ResolvePath(explicit string) (string, error) {
	if path := strings.TrimSpace(explicit); path != "" {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", fmt.Errorf("resolve kubeconfig: %w", err)
		}
		if info, err := os.Stat(abs); err != nil || info.IsDir() {
			return "", fmt.Errorf("kubeconfig not found: %s", abs)
		}
		return abs, nil
	}
	for _, candidate := range clientcmd.NewDefaultClientConfigLoadingRules().GetLoadingPrecedence() {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			abs, err := filepath.Abs(candidate)
			if err != nil {
				return "", fmt.Errorf("resolve kubeconfig: %w", err)
			}
			return abs, nil
		}
	}
	return "", fmt.Errorf("no kubeconfig found; set --kubeconfig or KUBECONFIG")
}

func loadingRules(kubeconfig string) *clientcmd.ClientConfigLoadingRules {
	if strings.TrimSpace(kubeconfig) == "" {
		return clientcmd.NewDefaultClientConfigLoadingRules()
	}
	return &clientcmd.ClientConfigLoadingRules{ExplicitPath: kubeconfig}
}

// NewFromKubeconfig builds a production client. An empty path uses the ambient
// kubeconfig (KUBECONFIG / ~/.kube/config) and its current context.
func NewFromKubeconfig(kubeconfig string) (*Client, error) {
	path := strings.TrimSpace(kubeconfig)
	if path != "" {
		resolved, err := ResolvePath(path)
		if err != nil {
			return nil, err
		}
		path = resolved
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		loadingRules(path),
		&clientcmd.ConfigOverrides{},
	).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}
	typed, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("kubernetes client: %w", err)
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("dynamic kubernetes client: %w", err)
	}
	return &Client{typed: typed, dynamic: dyn}, nil
}

// NewWithClients wraps injected typed and dynamic clients, primarily for tests.
func NewWithClients(typed kubernetes.Interface, dyn dynamic.Interface) *Client {
	return &Client{typed: typed, dynamic: dyn}
}

// Typed exposes the underlying client-go interface.
func (c *Client) Typed() kubernetes.Interface { return c.typed }

// Dynamic exposes the dynamic client for cluster APIs without generated types.
func (c *Client) Dynamic() dynamic.Interface { return c.dynamic }

// RefreshApplication asks Argo CD to refresh an Application from its source.
func (c *Client) RefreshApplication(ctx context.Context, namespace, name string) error {
	applications := schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "applications"}
	patch := []byte(`{"metadata":{"annotations":{"argocd.argoproj.io/refresh":"normal"}}}`)
	if _, err := c.dynamic.Resource(applications).Namespace(namespace).Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("refresh application %s/%s: %w", namespace, name, err)
	}
	return nil
}
