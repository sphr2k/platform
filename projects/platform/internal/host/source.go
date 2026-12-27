package host

import (
	"fmt"
	"os"
	"path/filepath"

	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// Source is the Homelab checkout with the access to what it describes.
type Source struct {
	Root, File, Kubeconfig, KnownHosts string
}

// Inventory reads platform.yaml. A relative path starts at the checkout.
func (s *Source) Inventory() (Inventory, error) {
	path := s.File
	if !filepath.IsAbs(path) {
		path = filepath.Join(s.Root, path)
	}
	inventory, err := Load(path)
	if err != nil {
		return inventory, fmt.Errorf("%s: %w", path, err)
	}
	return inventory, nil
}

// KubeconfigPath is where `export kubeconfig` writes and every command reads.
func KubeconfigPath(inventory Inventory) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".kube", "projects", inventory.Cluster.Context+".yaml"), nil
}

// GitOpsCheckout is the local clone of the repository that Argo CD reads.
func (s *Source) GitOpsCheckout() string {
	if checkout := os.Getenv("GITOPS_REPO"); checkout != "" {
		return checkout
	}
	return filepath.Join(s.Root, "..", "homelab-gitops")
}

// REST opens the cluster with the identity of the operator.
func (s *Source) REST(inventory Inventory) (*rest.Config, error) {
	path := s.Kubeconfig
	if path == "" {
		var err error
		if path, err = KubeconfigPath(inventory); err != nil {
			return nil, err
		}
	}
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("no kubeconfig at %s: run `platformctl export kubeconfig`", path)
	}
	return clientcmd.BuildConfigFromFlags("", path)
}

// KnownHostsFile has the verified host keys.
func (s *Source) KnownHostsFile() (string, error) {
	if s.KnownHosts != "" {
		return s.KnownHosts, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ssh", "known_hosts"), nil
}
