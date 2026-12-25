package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/host"
	"github.com/sphr2k/platform/projects/platform/internal/secretref"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const (
	argoNamespace = "argocd"
	repoTypeLabel = "argocd.argoproj.io/secret-type"
)

var externalSecrets = schema.GroupVersionResource{Group: "external-secrets.io", Version: "v1", Resource: "externalsecrets"}

// credential is one of the two Secrets that must exist before Argo CD and the
// External Secrets Operator can fetch anything themselves.
type credential struct {
	namespace, name string
	reference       secretref.Value
	labels          map[string]string
	// parse validates the value and splits it into the fields of the Secret.
	parse func([]byte) (map[string]string, error)
	// repository is set when the Secret must belong to this repository.
	repository string
}

func (c credential) String() string { return c.namespace + "/" + c.name }

func credentials(inventory host.Inventory) []credential {
	gitops := inventory.Cluster.GitOps
	result := []credential{{
		namespace: argoNamespace, name: "homelab-gitops", reference: gitops.Credentials, repository: gitops.Repository,
		labels: map[string]string{repoTypeLabel: "repository"},
		parse:  func(raw []byte) (map[string]string, error) { return repositoryData(raw, gitops.Repository) },
	}}
	if external := inventory.Cluster.ExternalSecrets; external != nil {
		result = append([]credential{{
			namespace: "external-secrets", name: "doppler-token", reference: external.Token, parse: serviceToken,
		}}, result...)
	}
	return result
}

func serviceToken(raw []byte) (map[string]string, error) {
	token := string(raw)
	if !strings.HasPrefix(token, "dp.st.") || len(token) <= len("dp.st.") || strings.ContainsAny(token, " \t\r\n") {
		return nil, errors.New("invalid Doppler service token")
	}
	return map[string]string{"token": token}, nil
}

func repositoryData(raw []byte, repository string) (map[string]string, error) {
	var data map[string]string
	if json.Unmarshal(raw, &data) != nil || len(data) != 5 || data["url"] != repository || data["type"] != "git" || data["githubAppID"] == "" || data["githubAppInstallationID"] == "" || data["githubAppPrivateKey"] == "" {
		return nil, errors.New("invalid GitHub App repository secret")
	}
	return data, nil
}

// inspect returns "missing", "unowned" or "External Secrets". It rejects a
// Secret of another repository or with a foreign owner.
func (c credential) inspect(ctx context.Context, api access) (string, error) {
	secret, err := api.typed.CoreV1().Secrets(c.namespace).Get(ctx, c.name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return "missing", nil
	}
	if err != nil {
		return "", err
	}
	if c.repository != "" && (secret.Labels[repoTypeLabel] != "repository" || string(secret.Data["url"]) != c.repository || string(secret.Data["type"]) != "git") {
		return "", fmt.Errorf("the Secret %s belongs to another repository", c)
	}
	for _, owner := range secret.OwnerReferences {
		if owner.Controller == nil || !*owner.Controller || owner.Kind != "ExternalSecret" || !strings.HasPrefix(owner.APIVersion, "external-secrets.io/") || owner.Name != c.name {
			return "", fmt.Errorf("the Secret %s has a foreign owner", c)
		}
		source, err := api.dynamic.Resource(externalSecrets).Namespace(c.namespace).Get(ctx, c.name, metav1.GetOptions{})
		if err != nil || source.GetUID() != owner.UID {
			return "", fmt.Errorf("the owner of the Secret %s does not exist", c)
		}
		return "External Secrets", nil
	}
	return "unowned", nil
}

func (c credential) create(ctx context.Context, api access, data map[string]string) error {
	if err := ensureNamespace(ctx, api, c.namespace); err != nil {
		return err
	}
	return createSecret(ctx, api, c.namespace, c.name, c.labels, data)
}

func ensureNamespace(ctx context.Context, api access, name string) error {
	_, err := api.typed.CoreV1().Namespaces().Create(ctx, &core.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}, metav1.CreateOptions{FieldManager: fieldManager})
	if apierrors.IsAlreadyExists(err) {
		return nil
	}
	return err
}

// createSecret never repeats the error of the API, which can quote the data.
func createSecret(ctx context.Context, api access, namespace, name string, labels, data map[string]string) error {
	secret := &core.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: labels}, StringData: data}
	_, err := api.typed.CoreV1().Secrets(namespace).Create(ctx, secret, metav1.CreateOptions{FieldManager: fieldManager})
	if err != nil {
		return fmt.Errorf("the API refused the Secret %s/%s: %s", namespace, name, apierrors.ReasonForError(err))
	}
	return nil
}
