package host

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/sphr2k/platform/projects/homelabctl/internal/secretref"
)

type credentialRecovery struct{ target, version string }
type seedCredential struct {
	namespace, name string
	ref             secretref.Value
}

var dopplerSeed = seedCredential{namespace: "external-secrets", name: "doppler-token"}

func (i Inventory) credential(target string) (seedCredential, error) {
	c := seedCredential{namespace: "argocd", name: "homelab-gitops", ref: i.Cluster.GitOps.Credentials}
	switch target {
	case "doppler":
		es := i.Cluster.ExternalSecrets
		if es == nil || es.Token.Ref == c.ref.Ref {
			return c, errors.New("distinct Doppler service token reference required")
		}
		c = dopplerSeed
		c.ref = es.Token
	case "repository":
	default:
		return c, errors.New("expected doppler or repository")
	}
	return c, i.Secrets.Providers.Check(c.ref)
}

func repositoryData(raw []byte, repo string) (map[string]string, error) {
	var creds map[string]string
	if json.Unmarshal(raw, &creds) != nil || len(creds) != 5 || creds["url"] != repo || creds["type"] != "git" || creds["githubAppID"] == "" || creds["githubAppInstallationID"] == "" || creds["githubAppPrivateKey"] == "" {
		return nil, errors.New("invalid GitHub App repository secret")
	}
	return creds, nil
}

func validServiceToken(b []byte) bool {
	return strings.HasPrefix(string(b), "dp.st.") && len(b) > 6 && !strings.ContainsAny(string(b), " \t\r\n")
}

type credentialStatus struct{ state, version string }

func (c seedCredential) inspect(run remote, repo string) (credentialStatus, error) {
	var status credentialStatus
	cmd := "k3s kubectl -n " + c.namespace + " get "
	raw, err := run(cmd+"secret "+c.name+" --ignore-not-found -o json", nil)
	if err != nil {
		return status, errors.New("credential lookup failed")
	}
	if raw == "" {
		return credentialStatus{state: "missing"}, nil
	}
	var secret struct {
		Metadata struct {
			ResourceVersion string
			Labels          map[string]string
			OwnerReferences []struct {
				APIVersion, Kind, Name, UID string
				Controller                  bool
			}
		}
		Data map[string][]byte
	}
	if json.Unmarshal([]byte(raw), &secret) != nil || secret.Metadata.ResourceVersion == "" {
		return status, errors.New("invalid credential metadata")
	}
	if c.namespace == "argocd" && (secret.Metadata.Labels["argocd.argoproj.io/secret-type"] != "repository" || string(secret.Data["url"]) != repo || string(secret.Data["type"]) != "git") {
		return status, errors.New("unexpected repository identity")
	}
	status = credentialStatus{"unowned", secret.Metadata.ResourceVersion}
	for _, owner := range secret.Metadata.OwnerReferences {
		if !owner.Controller || owner.Kind != "ExternalSecret" || !strings.HasPrefix(owner.APIVersion, "external-secrets.io/") || owner.Name != c.name || owner.UID == "" {
			return status, errors.New("foreign credential owner")
		}
		uid, err := run(cmd+"externalsecret.external-secrets.io "+c.name+" -o jsonpath={.metadata.uid}", nil)
		if err != nil || uid != owner.UID {
			return status, errors.New("credential owner mismatch")
		}
		status.state = "ESO"
	}
	return status, nil
}

func ensureDopplerNamespace(run remote) error {
	ns, err := run("k3s kubectl get namespace external-secrets --ignore-not-found -o name", nil)
	if err != nil {
		return err
	}
	if ns == "" {
		_, err = run("k3s kubectl create namespace external-secrets", nil)
	}
	return err
}

func (c seedCredential) write(run remote, values map[string]string, version string) error {
	meta := map[string]any{"name": c.name, "namespace": c.namespace}
	if c.namespace == "argocd" {
		meta["labels"] = map[string]string{"argocd.argoproj.io/secret-type": "repository"}
	}
	cmd := "k3s kubectl create -f -"
	if version != "" {
		meta["resourceVersion"] = version
		cmd = "k3s kubectl -n " + c.namespace + " patch secret " + c.name + " --type=merge --patch-file=/dev/stdin"
	}
	payload, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": meta, "stringData": values})
	if err != nil {
		return err
	}
	if _, err = run(cmd, payload); err != nil {
		return errors.New("credential seed failed")
	}
	return nil
}

func (i Inventory) recoverCredential(ctx context.Context, r credentialRecovery, run remote, get secretref.Lookup) error {
	c, err := i.credential(r.target)
	if err != nil {
		return err
	}
	current, err := c.inspect(run, i.Cluster.GitOps.Repository)
	if err != nil {
		return err
	}
	if current.version != r.version {
		return errors.New("credential exists or changed; verify its state before recovery")
	}
	raw, err := i.Secrets.Providers.Resolve(ctx, c.ref, get)
	if err != nil {
		return err
	}
	if r.target == "doppler" {
		if !validServiceToken(raw) {
			return errors.New("invalid Doppler service token")
		}
		if err := ensureDopplerNamespace(run); err != nil {
			return err
		}
		return c.write(run, map[string]string{"token": string(raw)}, r.version)
	}
	creds, err := repositoryData(raw, i.Cluster.GitOps.Repository)
	if err != nil {
		return err
	}
	return c.write(run, creds, r.version)
}
