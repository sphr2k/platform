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
	"reflect"

	"github.com/sphr2k/platform/projects/platform/internal/host"
	"k8s.io/client-go/tools/clientcmd"
	api "k8s.io/client-go/tools/clientcmd/api"
)

// kubeconfig describes the access of an operator: one context for each way to
// the API, all with the same login. The login itself stays in the keyring of
// the workstation, so the file contains no secret.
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
	add := func(context, server string, ca []byte) {
		config.Clusters[context] = &api.Cluster{Server: server, CertificateAuthorityData: ca}
		config.Contexts[context] = &api.Context{Cluster: context, AuthInfo: name}
	}
	authority := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	add(name, "https://"+target.API+":6443", authority)
	for id, node := range inventory.Hosts.Nodes {
		if node.Role == host.Server && node.Address != target.API {
			add(name+"-"+id, "https://"+node.Address+":6443", authority)
		}
	}
	if target.Domain != "" {
		// The gateway has a public certificate.
		add(name+"-remote", "https://api."+target.Domain, nil)
	}
	config.AuthInfos[name] = &api.AuthInfo{Exec: &api.ExecConfig{
		APIVersion: "client.authentication.k8s.io/v1", Command: "kubectl", InteractiveMode: api.IfAvailableExecInteractiveMode,
		Args: []string{"oidc-login", "get-token", "--oidc-issuer-url=" + login.Issuer, "--oidc-client-id=" + login.ClientID, "--oidc-pkce-method=S256", "--listen-address=127.0.0.1:8000", "--oidc-redirect-url=http://localhost:8000", "--token-cache-storage=keyring", "--oidc-extra-scope=groups", "--oidc-extra-scope=offline_access", "--skip-open-browser", "--authentication-timeout-sec=5"},
	}}
	return clientcmd.Write(*config)
}

// save writes a private file. It replaces an existing one only if that is an
// earlier export for the same user.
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
		if old, err := os.ReadFile(path); err == nil && exported(old, data) {
			return os.Rename(temporary.Name(), path)
		}
	}
	return fmt.Errorf("%s exists with other content or open permissions: choose another path with --to", path)
}

// exported reports whether old has only the user of data, without a credential.
func exported(old, data []byte) bool {
	before, err := clientcmd.Load(old)
	if err != nil {
		return false
	}
	after, err := clientcmd.Load(data)
	if err != nil || len(before.AuthInfos) != 1 {
		return false
	}
	for name, user := range before.AuthInfos {
		if after.AuthInfos[name] == nil || user.Exec == nil {
			return false
		}
		login := *user
		login.Exec, login.LocationOfOrigin, login.Extensions = nil, "", nil
		if !reflect.DeepEqual(login, api.AuthInfo{}) {
			return false
		}
	}
	return true
}
