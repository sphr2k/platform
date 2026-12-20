package host

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/sphr2k/platform/projects/homelabctl/internal/secretref"
	"k8s.io/client-go/tools/clientcmd"
	api "k8s.io/client-go/tools/clientcmd/api"
)

// KubeconfigCommand is a local client operation. It never connects to a host.
func KubeconfigCommand(root, config *string) *cobra.Command {
	var output string
	c := &cobra.Command{Use: "kubeconfig", Short: "Write a standalone OIDC kubeconfig from the trusted inventory and public server CA", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		path := *config
		if !filepath.IsAbs(path) {
			path = filepath.Join(*root, path)
		}
		i, err := Load(path)
		if err != nil {
			return err
		}
		ca, err := os.ReadFile(filepath.Join(*root, "infrastructure", "server-ca.crt"))
		if err != nil {
			return err
		}
		data, err := i.kubeconfig(cmd.Context(), ca, secretref.Doppler)
		if err != nil {
			return err
		}
		if output == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			output = filepath.Join(home, ".kube", "projects", i.Targets["k3s"].Context+".yaml")
		}
		if err := saveConfig(output, data); err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), output)
		return err
	}}
	c.Flags().StringVar(&output, "output", "", "Destination (defaults to ~/.kube/projects/<context>.yaml)")
	return c
}

func (i Inventory) kubeconfig(ctx context.Context, ca []byte, get secretref.Lookup) ([]byte, error) {
	target := i.Targets["k3s"]
	name := target.Context
	block, rest := pem.Decode(ca)
	if !label.MatchString(name) || block == nil || block.Type != "CERTIFICATE" || !bytes.HasPrefix(bytes.TrimSpace(ca), []byte("-----BEGIN CERTIFICATE-----")) || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected a context and one public CA certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA {
		return nil, errors.New("invalid server CA")
	}
	for _, n := range i.Hosts.Nodes {
		if n.Role != "server" {
			continue
		}
		issuer, client, err := i.oidc(ctx, n, get)
		if err != nil {
			return nil, err
		}
		cfg := api.NewConfig()
		cfg.CurrentContext = name
		cfg.Clusters[name] = &api.Cluster{Server: "https://" + target.API + ":6443", CertificateAuthorityData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})}
		cfg.Contexts[name] = &api.Context{Cluster: name, AuthInfo: name}
		cfg.AuthInfos[name] = &api.AuthInfo{Exec: &api.ExecConfig{
			APIVersion: "client.authentication.k8s.io/v1", Command: "kubectl", InteractiveMode: api.IfAvailableExecInteractiveMode,
			Args: []string{"oidc-login", "get-token", "--oidc-issuer-url=" + issuer, "--oidc-client-id=" + client, "--oidc-pkce-method=S256", "--listen-address=127.0.0.1:8000", "--oidc-redirect-url=http://localhost:8000", "--token-cache-storage=keyring", "--oidc-extra-scope=groups", "--oidc-extra-scope=offline_access", "--skip-open-browser", "--authentication-timeout-sec=5"},
		}}
		return clientcmd.Write(*cfg)
	}
	return nil, errors.New("missing server")
}

func saveConfig(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".oidc-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Link(tmp.Name(), path); !os.IsExist(err) {
		return err
	}
	info, err := os.Lstat(path)
	if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 {
		old, err := os.ReadFile(path)
		if err == nil && bytes.Equal(old, data) {
			return nil
		}
	}
	return errors.New("refusing to overwrite an existing or insecure kubeconfig; choose another --output")
}
