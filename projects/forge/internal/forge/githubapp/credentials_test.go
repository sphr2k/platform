package githubapp

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"testing"
)

func TestDopplerEncodedGitHubAppKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	t.Setenv("GITHUB_APP_ID", "5533318")
	t.Setenv("GITHUB_APP_INSTALLATION_ID", "176696348")
	t.Setenv("GITHUB_APP_PRIVATE_KEY", "")
	t.Setenv("GITHUB_APP_PRIVATE_KEY_B64", base64.StdEncoding.EncodeToString(encoded))
	client, err := NewFromEnvironment()
	if err != nil {
		t.Fatal(err)
	}
	if client.expectedInstallationID != 176696348 {
		t.Fatalf("unexpected installation ID %d", client.expectedInstallationID)
	}
	t.Setenv("GITHUB_APP_PRIVATE_KEY_B64", "not-base64!")
	if _, err := NewFromEnvironment(); err == nil {
		t.Fatal("invalid private key base64 accepted")
	}
}
