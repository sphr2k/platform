// Package credentialprovider answers the kubelet, which asks for a login before it pulls an image.
package credentialprovider

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"oras.land/oras-go/v2/registry/remote/auth"
)

// Command is the argument that the kubelet configuration passes to the agent.
const Command = "credential-provider"

const apiVersion = "credentialprovider.kubelet.k8s.io/v1"

type typeMeta struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
}

type request struct {
	typeMeta
	Image string `json:"image"`
}

type response struct {
	typeMeta
	CacheKeyType  string           `json:"cacheKeyType"`
	CacheDuration string           `json:"cacheDuration"`
	Auth          map[string]login `json:"auth,omitempty"`
}

type login struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// Run answers one CredentialProviderRequest with the login for the registry of the image.
func Run(ctx context.Context, in io.Reader, out io.Writer, logins auth.CredentialFunc) error {
	var asked request
	if err := json.NewDecoder(in).Decode(&asked); err != nil {
		return errors.New("invalid CredentialProviderRequest")
	}
	if asked.APIVersion != apiVersion || asked.Kind != "CredentialProviderRequest" {
		return errors.New("expected a CredentialProviderRequest of " + apiVersion)
	}
	host, _, _ := strings.Cut(asked.Image, "/")
	found, err := logins(ctx, host)
	if err != nil {
		return err
	}
	// The kubelet must not cache, so that a new login counts from the next pull.
	answer := response{typeMeta: typeMeta{apiVersion, "CredentialProviderResponse"}, CacheKeyType: "Registry", CacheDuration: "0s"}
	if found != auth.EmptyCredential {
		answer.Auth = map[string]login{host: {found.Username, found.Password}}
	}
	return json.NewEncoder(out).Encode(answer)
}
