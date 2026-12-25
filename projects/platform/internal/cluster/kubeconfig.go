package cluster

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"github.com/sphr2k/platform/projects/platform/internal/host"
	"k8s.io/client-go/tools/clientcmd"
	api "k8s.io/client-go/tools/clientcmd/api"
)

// kubeconfig describes the access of an operator. The login itself stays in
// the keyring of the workstation, so the file contains no secret.
func kubeconfig(inventory host.Inventory, ca []byte) ([]byte, error) {
	target, login := inventory.Cluster, inventory.Auth.KubernetesAPI
	if issuer, err := url.Parse(login.Issuer); err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" || login.ClientID == "" {
		return nil, errors.New("the inventory needs auth.kubernetesAPI with issuer and clientID")
	}
	block, rest := pem.Decode(ca)
	if block == nil || block.Type != "CERTIFICATE" || !bytes.HasPrefix(bytes.TrimSpace(ca), []byte("-----BEGIN CERTIFICATE-----")) || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected one public CA certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !certificate.IsCA {
		return nil, errors.New("invalid server CA")
	}
	name, config := target.Context, api.NewConfig()
	config.CurrentContext = name
	config.Clusters[name] = &api.Cluster{Server: "https://" + target.API + ":6443", CertificateAuthorityData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})}
	config.Contexts[name] = &api.Context{Cluster: name, AuthInfo: name}
	config.AuthInfos[name] = &api.AuthInfo{Exec: &api.ExecConfig{
		APIVersion: "client.authentication.k8s.io/v1", Command: "kubectl", InteractiveMode: api.IfAvailableExecInteractiveMode,
		Args: []string{"oidc-login", "get-token", "--oidc-issuer-url=" + login.Issuer, "--oidc-client-id=" + login.ClientID, "--oidc-pkce-method=S256", "--listen-address=127.0.0.1:8000", "--oidc-redirect-url=http://localhost:8000", "--token-cache-storage=keyring", "--oidc-extra-scope=groups", "--oidc-extra-scope=offline_access", "--skip-open-browser", "--authentication-timeout-sec=5"},
	}}
	return clientcmd.Write(*config)
}

// save writes a new private file. It accepts an existing one only if it is the same.
func save(path string, data []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".oidc-*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	_, err = temporary.Write(data)
	if err := errors.Join(err, temporary.Close()); err != nil {
		return err
	}
	if err = os.Link(temporary.Name(), path); !os.IsExist(err) {
		return err
	}
	info, err := os.Lstat(path)
	if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0 {
		if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
			return nil
		}
	}
	return fmt.Errorf("%s exists with other content or open permissions: choose another path with --to", path)
}
