package credentials

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeSource struct {
	values map[string]string
	errors map[string]error
	calls  []string
}

func (f *fakeSource) Read(_ context.Context, name string) (string, error) {
	f.calls = append(f.calls, name)
	if err := f.errors[name]; err != nil {
		return "", err
	}
	return f.values[name], nil
}

func resolver(env map[string]string, source *fakeSource) Resolver {
	return Resolver{
		LookupEnv: func(name string) string { return env[name] },
		Secrets:   source,
	}
}

func TestHCloudUsesEnvironmentOverrideWithoutDoppler(t *testing.T) {
	source := &fakeSource{}
	token, err := resolver(map[string]string{"HCLOUD_TOKEN": "override"}, source).HCloud(context.Background(), "")
	if err != nil {
		t.Fatalf("HCloud() error = %v", err)
	}
	if token != "override" || len(source.calls) != 0 {
		t.Fatalf("token=%q Doppler calls=%v", token, source.calls)
	}
}

func TestDopplerArgumentsIncludeExplicitProjectAndConfig(t *testing.T) {
	got := dopplerArgs("homelab", "prd", HCloudSecretName)
	want := []string{
		"secrets", "get", HCloudSecretName, "--plain",
		"--project", "homelab", "--config", "prd",
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("dopplerArgs() = %v, want %v", got, want)
	}
}

func TestHCloudReadsHetznerTokenFromDoppler(t *testing.T) {
	source := &fakeSource{values: map[string]string{HCloudSecretName: "from-doppler\n"}}
	token, err := resolver(nil, source).HCloud(context.Background(), "")
	if err != nil {
		t.Fatalf("HCloud() error = %v", err)
	}
	if token != "from-doppler" || len(source.calls) != 1 || source.calls[0] != HCloudSecretName {
		t.Fatalf("token=%q Doppler calls=%v", token, source.calls)
	}
}

func TestESXiReadsJSONAndNormalizesEndpoint(t *testing.T) {
	source := &fakeSource{values: map[string]string{
		ESXiSecretName: `{"hostname":"esxi.example.test","username":"admin","password":"secret"}`,
	}}
	got, err := resolver(nil, source).ESXi(context.Background(), "")
	if err != nil {
		t.Fatalf("ESXi() error = %v", err)
	}
	want := ESXiCredentials{
		URL:      "https://esxi.example.test/sdk",
		Username: "admin",
		Password: "secret",
		Insecure: true,
	}
	if got != want {
		t.Fatalf("ESXi() = %#v, want %#v", got, want)
	}
}

func TestESXiMergesPartialEnvironmentOverrides(t *testing.T) {
	source := &fakeSource{values: map[string]string{
		ESXiSecretName: `{"hostname":"esxi.example.test","username":"doppler-user","password":"doppler-pass"}`,
	}}
	got, err := resolver(map[string]string{
		"GOVC_URL":      "https://override.example.test/sdk",
		"GOVC_USERNAME": "override-user",
		"GOVC_INSECURE": "false",
	}, source).ESXi(context.Background(), "")
	if err != nil {
		t.Fatalf("ESXi() error = %v", err)
	}
	if got.URL != "https://override.example.test/sdk" || got.Username != "override-user" || got.Password != "doppler-pass" || got.Insecure {
		t.Fatalf("ESXi() = %#v", got)
	}
}

func TestESXiCompleteOverrideDoesNotReadDoppler(t *testing.T) {
	source := &fakeSource{}
	_, err := resolver(map[string]string{
		"GOVC_URL":      "https://esxi.example.test/sdk",
		"GOVC_USERNAME": "admin",
		"GOVC_PASSWORD": "secret",
	}, source).ESXi(context.Background(), "")
	if err != nil {
		t.Fatalf("ESXi() error = %v", err)
	}
	if len(source.calls) != 0 {
		t.Fatalf("Doppler calls = %v", source.calls)
	}
}

func TestESXiRejectsMalformedOrIncompleteSecretWithoutLeakingValues(t *testing.T) {
	for name, source := range map[string]*fakeSource{
		"malformed":     {values: map[string]string{ESXiSecretName: `{"password":"super-secret"`}},
		"missing field": {values: map[string]string{ESXiSecretName: `{"hostname":"esxi.example.test","username":"admin","password":""}`}},
		"reader error":  {errors: map[string]error{ESXiSecretName: errors.New("command failed: super-secret")}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := resolver(nil, source).ESXi(context.Background(), "")
			if err == nil {
				t.Fatal("ESXi() error = nil")
			}
			if strings.Contains(err.Error(), "super-secret") {
				t.Fatalf("ESXi() leaked secret in error: %v", err)
			}
		})
	}
}

func TestOCIReadsJSONSigningCredentialsFromDoppler(t *testing.T) {
	const privateKey = "-----BEGIN PRIVATE KEY-----\nfixture-key-material\n-----END PRIVATE KEY-----\n"
	source := &fakeSource{values: map[string]string{OCISecretName: `{"tenancy_ocid":"tenancy","user_ocid":"user","fingerprint":"aa:bb","private_key":"-----BEGIN PRIVATE KEY-----\nfixture-key-material\n-----END PRIVATE KEY-----\n","region":"eu-frankfurt-1"}`}}
	got, err := resolver(nil, source).OCI(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if got.TenancyOCID != "tenancy" || got.CompartmentOCID != "tenancy" || got.UserOCID != "user" || got.Region != "eu-frankfurt-1" || got.PrivateKey != privateKey {
		t.Fatal("OCI() did not preserve the signing fields or default compartment")
	}
	if len(source.calls) != 1 || source.calls[0] != OCISecretName {
		t.Fatalf("Doppler calls = %v", source.calls)
	}
}

func TestOCIRejectsMalformedIncompleteOrNonRootCompartmentSecretWithoutLeakingKey(t *testing.T) {
	for name, payload := range map[string]string{
		"malformed":         `{"private_key":"private-fixture-key"`,
		"missing field":     `{"tenancy_ocid":"tenancy","user_ocid":"user","fingerprint":"aa:bb","private_key":"private-fixture-key"}`,
		"other compartment": `{"tenancy_ocid":"tenancy","compartment_ocid":"other","user_ocid":"user","fingerprint":"aa:bb","private_key":"private-fixture-key","region":"eu-frankfurt-1"}`,
	} {
		t.Run(name, func(t *testing.T) {
			source := &fakeSource{values: map[string]string{OCISecretName: payload}}
			_, err := resolver(nil, source).OCI(context.Background(), "")
			if err == nil {
				t.Fatal("OCI() error = nil")
			}
			if strings.Contains(err.Error(), "private-fixture-key") {
				t.Fatalf("OCI() leaked signing material in error: %v", err)
			}
		})
	}
}
