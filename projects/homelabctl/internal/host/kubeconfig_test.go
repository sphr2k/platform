package host

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"slices"
	"testing"

	"github.com/sphr2k/platform/projects/homelabctl/internal/secretref"
	"k8s.io/client-go/tools/clientcmd"
)

func checkKubeconfig(t *testing.T, i Inventory) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	get := func(_ context.Context, _ secretref.Provider, k string) ([]byte, error) {
		switch k {
		case "ISSUER":
			return []byte("https://example.org"), nil
		case "CLIENT":
			return []byte("test-client"), nil
		}
		t.Fatalf("unexpected credential read: %s", k)
		return nil, nil
	}
	if _, err := i.kubeconfig(t.Context(), append(ca, ca...), get); err == nil {
		t.Fatal("accepted additional PEM data")
	}
	data, err := i.kubeconfig(t.Context(), ca, get)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := clientcmd.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CurrentContext != "test" || cfg.Clusters["test"].Server != "https://192.168.10.1:6443" {
		t.Fatal("wrong API")
	}
	a := cfg.AuthInfos["test"]
	if a.Token != "" || len(a.ClientKeyData) != 0 || a.Exec == nil || a.Exec.Command != "kubectl" {
		t.Fatal("expected exec-only authentication")
	}
	for _, arg := range []string{"oidc-login", "--oidc-extra-scope=groups", "--oidc-extra-scope=offline_access", "--skip-open-browser", "--authentication-timeout-sec=5", "--oidc-pkce-method=S256", "--token-cache-storage=keyring", "--oidc-client-id=test-client"} {
		if !slices.Contains(a.Exec.Args, arg) {
			t.Fatal(arg)
		}
	}
	path := t.TempDir() + "/test.yaml"
	for range 2 {
		if err := saveConfig(path, data); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe permissions")
	}
	if saveConfig(path, []byte("different")) == nil {
		t.Fatal("overwrote a different configuration")
	}
}
