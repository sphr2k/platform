package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"

	rig "github.com/k0sproject/rig/v2"
	"github.com/k0sproject/rig/v2/sh"
	cryptossh "golang.org/x/crypto/ssh"
	"k8s.io/client-go/tools/clientcmd"
)

type hostReader interface {
	Read(context.Context, string) ([]byte, error)
	Run(context.Context, string, ...string) (string, error)
}
type remoteHost struct {
	client *rig.Client
}

func (h remoteHost) Run(ctx context.Context, name string, args ...string) (string, error) {
	return h.client.ExecOutputContext(ctx, sh.Command(name, args...))
}
func (h remoteHost) Read(ctx context.Context, path string) ([]byte, error) {
	if _, err := h.Run(ctx, "test", "-f", path); err != nil {
		var exit *cryptossh.ExitError
		if errors.As(err, &exit) && exit.ExitStatus() == 1 {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	if path == "/etc/kubernetes/kubelet.conf" {
		// Never pull an embedded host private key or bearer token into the operator process.
		_, err := h.Run(ctx, "grep", "-qE", `client-key-data|(^|[[:space:]])token[[:space:]]*:|"token"[[:space:]]*:`, path)
		if err == nil {
			return nil, fmt.Errorf("embedded worker credential cannot be inspected remotely")
		}
		var exit *cryptossh.ExitError
		if !errors.As(err, &exit) || exit.ExitStatus() != 1 {
			return nil, err
		}
	}
	data, err := h.Run(ctx, "cat", path)
	if err != nil {
		var exit *cryptossh.ExitError
		if errors.As(err, &exit) && exit.ExitStatus() == 1 {
			return nil, os.ErrNotExist
		}
	}
	return []byte(data), err
}

var miseVersionPattern = regexp.MustCompile(`(?m)^(\d+\.\d+\.\d+)\s+linux-`)

var hostVersionPattern = regexp.MustCompile(`\bv?(\d+\.\d+\.\d+)\b`)

func inspectHost(ctx context.Context, reader hostReader, hashes map[string]string, release string) (Inspection, error) {
	info := Inspection{Versions: map[string]string{}}
	for _, name := range []string{componentKubelet, componentContainerd, componentCRIO, componentRunc, componentCrictl, componentFabrik, "mise"} {
		binary := name
		if name == componentFabrik {
			// This operator-managed link is the bootstrap CLI, not the
			// Kubernetes-managed host dataplane executable.
			binary = "/usr/local/bin/fabrik"
		}
		if name == componentKubelet || name == componentCRIO || name == componentRunc || name == componentCrictl {
			binary = "/usr/bin/" + name
		}
		out, err := reader.Run(ctx, "env", binary, "--version")
		if err != nil {
			var remote *cryptossh.ExitError
			var local *exec.ExitError
			var missing *exec.Error
			if !errors.As(err, &remote) && !errors.As(err, &local) && !errors.As(err, &missing) {
				return info, err
			}
			continue
		}
		pattern := hostVersionPattern
		if name == "mise" {
			pattern = miseVersionPattern
		}
		if match := pattern.FindStringSubmatch(out); len(match) > 0 {
			info.Versions[name] = match[1]
		}
	}
	data, err := reader.Read(ctx, "/etc/kubernetes/kubelet.conf")
	if err == nil {
		kubeconfig, err := clientcmd.Load(data)
		if err != nil {
			return info, err
		}
		selected := kubeconfig.Contexts[kubeconfig.CurrentContext]
		if selected == nil {
			return info, fmt.Errorf("worker current context is missing")
		}
		cluster := kubeconfig.Clusters[selected.Cluster]
		if cluster == nil {
			return info, fmt.Errorf("worker cluster is missing")
		}
		info.API = cluster.Server
		ca := cluster.CertificateAuthorityData
		if len(ca) == 0 {
			ca, err = reader.Read(ctx, cluster.CertificateAuthority)
			if err != nil {
				return info, err
			}
		}
		hash := sha256.Sum256(ca)
		info.CAHash = hex.EncodeToString(hash[:])
	} else if !os.IsNotExist(err) {
		return info, err
	}
	data, err = reader.Read(ctx, "/var/lib/fabrik/claim.json")
	if err == nil {
		var claim struct {
			Name    string `json:"name"`
			UID     string `json:"uid"`
			Address string `json:"address"`
		}
		if err = json.Unmarshal(data, &claim); err != nil {
			return info, err
		}
		info.ClaimName = claim.Name
		info.ClaimUID = claim.UID
		info.Address, _, _ = strings.Cut(claim.Address, "/")
	} else if !os.IsNotExist(err) {
		return info, err
	}
	_, err = reader.Run(ctx, "test", "-e", "/var/lib/kubelet/pki/kubelet-server-current.pem")
	info.Serving = err == nil
	for path, expected := range hashes {
		out, err := reader.Run(ctx, "sha256sum", path)
		fields := strings.Fields(out)
		if err != nil || len(fields) == 0 || fields[0] != expected {
			info.Files = append(info.Files, path)
		}
	}
	return info, nil
}
