package host

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/homelabctl/internal/inventory"
	"github.com/sphr2k/platform/projects/homelabctl/internal/secretref"
)

func TestCredentialRecovery(t *testing.T) {
	var i Inventory
	i.Cluster = &inventory.Cluster{ExternalSecrets: &inventory.ExternalSecrets{Token: secretref.Value{Ref: secretref.Ref{Provider: "test", Key: "TOKEN"}}}}
	i.Secrets.Providers = secretref.Providers{"test": {Type: "doppler", Project: "example", Config: "test"}}
	const token = "dp.st.secret-test"
	get := func(_ context.Context, _ secretref.Provider, key string) ([]byte, error) {
		if key != "TOKEN" {
			t.Fatal("unrelated credential resolved")
		}
		return []byte(token), nil
	}
	for _, tc := range []struct{ existing, version, want string }{
		{"", "", "create -f -"},
		{`{"metadata":{"resourceVersion":"9"}}`, "", ""},
		{`{"metadata":{"resourceVersion":"9"}}`, "8", ""},
		{`{"metadata":{"resourceVersion":"9"}}`, "9", "patch secret doppler-token"},
		{`{"metadata":{"resourceVersion":"9","ownerReferences":[{"name":"other"}]}}`, "9", ""},
	} {
		writes := 0
		run := func(cmd string, b []byte) (string, error) {
			if strings.Contains(cmd, token) {
				t.Fatal("secret in command")
			}
			if strings.Contains(cmd, "get secret") {
				return tc.existing, nil
			}
			if strings.Contains(cmd, "get namespace") {
				return "namespace/external-secrets", nil
			}
			if tc.want == "" || !strings.Contains(cmd, tc.want) || !strings.Contains(string(b), token) {
				t.Fatal("unexpected write")
			}
			writes++
			return "", nil
		}
		err := i.recoverCredential(t.Context(), credentialRecovery{"doppler", tc.version}, run, get)
		if (err == nil) != (tc.want != "") || (err == nil && writes != 1) {
			t.Fatalf("unexpected recovery result: %v", err)
		}
	}
}

func TestSeedCredentialWriteRedactsErrors(t *testing.T) {
	err := dopplerSeed.write(func(string, []byte) (string, error) { return "", errors.New("private-value") }, map[string]string{"token": "private-value"}, "")
	if err == nil || strings.Contains(err.Error(), "private-value") {
		t.Fatal("unsafe credential error")
	}
}
