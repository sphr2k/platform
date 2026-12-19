package bootstrap

import (
	"context"
	"fmt"

	"gopkg.in/yaml.v3"
)

// TokenPrompter supplies the Doppler service token when the cluster secret is
// absent. The interactive implementation prompts on the terminal; tests supply
// a static value.
type TokenPrompter interface {
	DopplerServiceToken(ctx context.Context) (string, error)
}

// TokenValidator checks a Doppler service token against the configured project.
type TokenValidator interface {
	Validate(ctx context.Context, token string) error
}

// SeedDopplerToken ensures the external-secrets Doppler token secret exists
// and is valid. A healthy existing token is left byte-for-byte unchanged.
func SeedDopplerToken(ctx context.Context, kube Kubectl, prompter TokenPrompter, validator TokenValidator, interactive bool, log Logger) error {
	exists, err := kube.Exists(ctx, "secret", DopplerTokenSecretName, DopplerTokenNamespace)
	if err != nil {
		return fmt.Errorf("check doppler token secret: %w", err)
	}
	if exists {
		current, err := kube.GetSecretField(ctx, DopplerTokenNamespace, DopplerTokenSecretName, "token")
		if err != nil {
			return fmt.Errorf("read existing doppler token: %w", err)
		}
		if validator != nil {
			if err := validator.Validate(ctx, string(current)); err == nil {
				log.Printf("secret %s/%s is healthy, leaving unchanged", DopplerTokenNamespace, DopplerTokenSecretName)
				return nil
			}
		}
		if !interactive {
			return fmt.Errorf("existing doppler token is invalid; re-run interactively to replace it")
		}
		log.Printf("existing doppler token is invalid; requesting replacement")
		token, err := prompter.DopplerServiceToken(ctx)
		if err != nil {
			return fmt.Errorf("read replacement doppler token: %w", err)
		}
		if token == "" {
			return fmt.Errorf("doppler service token is empty")
		}
		if validator != nil {
			if err := validator.Validate(ctx, token); err != nil {
				return fmt.Errorf("replacement doppler token is invalid")
			}
		}
		return applyDopplerToken(ctx, kube, token, log)
	}

	token, err := prompter.DopplerServiceToken(ctx)
	if err != nil {
		return fmt.Errorf("read doppler service token: %w", err)
	}
	if token == "" {
		return fmt.Errorf("doppler service token is empty")
	}
	if validator != nil {
		if err := validator.Validate(ctx, token); err != nil {
			return fmt.Errorf("doppler service token is invalid")
		}
	}

	nsExists, err := kube.Exists(ctx, "namespace", DopplerTokenNamespace, "")
	if err != nil {
		return fmt.Errorf("check namespace %s: %w", DopplerTokenNamespace, err)
	}
	if !nsExists {
		if err := kube.CreateNamespace(ctx, DopplerTokenNamespace); err != nil {
			return fmt.Errorf("create namespace %s: %w", DopplerTokenNamespace, err)
		}
	}

	return applyDopplerToken(ctx, kube, token, log)
}

func applyDopplerToken(ctx context.Context, kube Kubectl, token string, log Logger) error {
	manifest, err := secretManifest(DopplerTokenSecretName, DopplerTokenNamespace, nil, map[string]string{
		"token": token,
	})
	if err != nil {
		return err
	}
	if err := kube.ApplyStdin(ctx, manifest); err != nil {
		return fmt.Errorf("apply doppler token secret: %w", err)
	}
	log.Printf("secret %s/%s seeded", DopplerTokenNamespace, DopplerTokenSecretName)
	return nil
}

// SeedArgoSecrets creates the Argo CD repository and runtime secrets from
// Doppler values. Both are applied declaratively so repeat runs converge
// without rotating values.
func SeedArgoSecrets(ctx context.Context, kube Kubectl, doppler DopplerResolver, argocdNamespace string, log Logger) error {
	if err := seedArgoRepoSecret(ctx, kube, doppler, argocdNamespace, log); err != nil {
		return err
	}
	return seedArgoRuntimeSecret(ctx, kube, doppler, argocdNamespace, log)
}

func seedArgoRepoSecret(ctx context.Context, kube Kubectl, doppler DopplerResolver, namespace string, log Logger) error {
	raw, err := doppler.GetSecret(ctx, ArgoRepoDopplerSecret)
	if err != nil {
		return fmt.Errorf("read %s from doppler: %w", ArgoRepoDopplerSecret, err)
	}
	var data struct {
		Type                 string `yaml:"type"`
		URL                  string `yaml:"url"`
		GithubAppID          string `yaml:"githubAppID"`
		GithubInstallationID string `yaml:"githubAppInstallationID"`
		GithubPrivateKey     string `yaml:"githubAppPrivateKey"`
	}
	if err := yaml.Unmarshal([]byte(raw), &data); err != nil {
		return fmt.Errorf("%s is not a YAML object", ArgoRepoDopplerSecret)
	}
	data.Type = orDefault(data.Type, "git")
	for field, value := range map[string]string{
		".url":                     data.URL,
		".githubAppID":             data.GithubAppID,
		".githubAppInstallationID": data.GithubInstallationID,
		".githubAppPrivateKey":     data.GithubPrivateKey,
	} {
		if value == "" {
			return fmt.Errorf("%s is missing %s", ArgoRepoDopplerSecret, field)
		}
	}

	manifest, err := secretManifest(ArgoRepoSecretName, namespace, map[string]string{
		"argocd.argoproj.io/secret-type": "repository",
	}, map[string]string{
		"type":                    data.Type,
		"url":                     data.URL,
		"githubAppID":             data.GithubAppID,
		"githubAppInstallationID": data.GithubInstallationID,
		"githubAppPrivateKey":     data.GithubPrivateKey,
	})
	if err != nil {
		return err
	}
	if err := kube.ApplyStdin(ctx, manifest); err != nil {
		return fmt.Errorf("apply argo repository secret: %w", err)
	}
	log.Printf("secret %s/%s seeded", namespace, ArgoRepoSecretName)
	return nil
}

func seedArgoRuntimeSecret(ctx context.Context, kube Kubectl, doppler DopplerResolver, namespace string, log Logger) error {
	raw, err := doppler.GetSecret(ctx, ArgoRuntimeDopplerSecret)
	if err != nil {
		return fmt.Errorf("read %s from doppler: %w", ArgoRuntimeDopplerSecret, err)
	}
	var data struct {
		ServerSecretKey    string `yaml:"serverSecretKey"`
		AdminPasswordHash  string `yaml:"adminPasswordHash"`
		AdminPasswordMtime string `yaml:"adminPasswordMtime"`
	}
	if err := yaml.Unmarshal([]byte(raw), &data); err != nil {
		return fmt.Errorf("%s is not a YAML object", ArgoRuntimeDopplerSecret)
	}
	for field, value := range map[string]string{
		".serverSecretKey":    data.ServerSecretKey,
		".adminPasswordHash":  data.AdminPasswordHash,
		".adminPasswordMtime": data.AdminPasswordMtime,
	} {
		if value == "" {
			return fmt.Errorf("%s is missing %s", ArgoRuntimeDopplerSecret, field)
		}
	}

	manifest, err := secretManifest(ArgoRuntimeSecretName, namespace, map[string]string{
		"app.kubernetes.io/component": "server",
		"app.kubernetes.io/name":      "argocd-secret",
		"app.kubernetes.io/part-of":   "argocd",
	}, map[string]string{
		"server.secretkey":    data.ServerSecretKey,
		"admin.password":      data.AdminPasswordHash,
		"admin.passwordMtime": data.AdminPasswordMtime,
	})
	if err != nil {
		return err
	}
	if err := kube.ApplyStdin(ctx, manifest); err != nil {
		return fmt.Errorf("apply argo runtime secret: %w", err)
	}
	log.Printf("secret %s/%s seeded", namespace, ArgoRuntimeSecretName)
	return nil
}

// secretManifest renders a v1/Secret manifest with stringData. The caller must
// keep the returned bytes out of logs and errors.
func secretManifest(name, namespace string, labels, stringData map[string]string) ([]byte, error) {
	doc := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]any{
			"name":      name,
			"namespace": namespace,
		},
		"stringData": stringData,
	}
	if len(labels) > 0 {
		doc["metadata"].(map[string]any)["labels"] = labels
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("render secret manifest %s/%s: %w", namespace, name, err)
	}
	return out, nil
}

func orDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
