package credentialprovider

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"oras.land/oras-go/v2/registry/remote/auth"
)

func TestRun(t *testing.T) {
	logins := func(_ context.Context, host string) (auth.Credential, error) {
		switch host {
		case "dhi.io":
			return auth.Credential{Username: "user", Password: "secret"}, nil
		case "broken.example":
			return auth.EmptyCredential, errors.New("no file")
		}
		return auth.EmptyCredential, nil
	}
	ask := func(version, image string) (string, error) {
		var out bytes.Buffer
		in := `{"apiVersion":"credentialprovider.kubelet.k8s.io/` + version + `","kind":"CredentialProviderRequest","image":"` + image + `"}`
		err := Run(t.Context(), strings.NewReader(in), &out, logins)
		return out.String(), err
	}
	const answer = `{"apiVersion":"credentialprovider.kubelet.k8s.io/v1","kind":"CredentialProviderResponse","cacheKeyType":"Registry","cacheDuration":"0s"`
	for image, want := range map[string]string{
		"dhi.io/python:3.14@sha256:abc": answer + `,"auth":{"dhi.io":{"username":"user","password":"secret"}}}` + "\n",
		"ghcr.io/dhi.io/python":         answer + "}\n",
	} {
		if got, err := ask("v1", image); err != nil || got != want {
			t.Fatal(image, got, err)
		}
	}
	if got, err := ask("v1", "broken.example/image"); err == nil || got != "" {
		t.Fatal("answered without the logins", got)
	}
	if got, err := ask("v2", "dhi.io/python"); err == nil || got != "" {
		t.Fatal("accepted another version", got)
	}
}
