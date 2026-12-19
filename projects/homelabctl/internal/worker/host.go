package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"gopkg.in/yaml.v3"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

const hostRoot = "/etc/homelab-node"
const previousRoot = "/var/lib/homelab-node/previous"
const enrollmentRoot = "/var/lib/kubelet/fabrik-enrollment"

const (
	hostInspect         = "inspect"
	hostInstall         = "install"
	hostPrepare         = "prepare"
	hostCheckpoint      = "checkpoint"
	hostActivate        = "activate"
	hostRecover         = "recover"
	hostFabrikBootstrap = "fabrik-bootstrap"
	hostCsr             = "csr"
	hostEnroll          = "enroll"
	architectureArm64   = "arm64"
)

// hostOptions carries local lifecycle phase inputs; it is never sent as an RPC.
type hostOptions struct {
	Action        string            `json:"action"`
	Files         map[string]string `json:"files,omitempty"`
	Fresh         bool              `json:"fresh,omitempty"`
	Components    []string          `json:"components,omitempty"`
	Node          config.Node       `json:"node,omitempty"`
	MiseVersion   string            `json:"miseVersion,omitempty"`
	MiseChecksums map[string]string `json:"miseChecksums,omitempty"`
	GitHubToken   string            `json:"githubToken,omitempty"`
	Kubeconfig    string            `json:"kubeconfig,omitempty"`
	Principal     string            `json:"principal,omitempty"`
	API           string            `json:"api,omitempty"`
	CA            string            `json:"ca,omitempty"`
	Certificate   string            `json:"certificate,omitempty"`
	Address       string            `json:"address,omitempty"`
	DNS           string            `json:"dns,omitempty"`
}

func (h *hostOps) installHostTools(ctx context.Context, request hostOptions) error {
	current, err := h.command(ctx, nil, "mise", "--version")
	installed := miseVersionPattern.FindStringSubmatch(current)
	if err != nil || len(installed) < 2 || installed[1] != request.MiseVersion {
		machine, err := h.command(ctx, nil, "uname", "-m")
		if err != nil {
			return err
		}
		arch := map[string]string{"x86_64": "x64", "aarch64": architectureArm64}[machine]
		checksum := request.MiseChecksums[arch]
		if arch == "" || len(checksum) != 64 {
			return fmt.Errorf("unsupported mise architecture or missing checksum")
		}
		directory, err := h.fs.MkdirTemp("/run", "homelab-mise-")
		if err != nil {
			return err
		}
		defer func() { _ = h.fs.RemoveAll(directory) }()
		url := fmt.Sprintf("https://github.com/jdx/mise/releases/download/v%s/mise-v%s-linux-%s.tar.xz", request.MiseVersion, request.MiseVersion, arch)
		download, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		response, err := (&http.Client{Timeout: 2 * time.Minute}).Do(download)
		if err != nil {
			return err
		}
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode != http.StatusOK {
			return fmt.Errorf("mise download returned %d", response.StatusCode)
		}
		archive := filepath.Join(directory, "mise.tar.xz")
		data, err := io.ReadAll(io.LimitReader(response.Body, 128<<20))
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != checksum {
			return fmt.Errorf("mise archive checksum mismatch")
		}
		if err = h.writeFile(archive, data, 0600); err != nil {
			return err
		}

		if _, err = h.command(ctx, nil, "tar", "-xJf", archive, "-C", directory); err != nil {
			return err
		}
		if err = h.copyFile(ctx, filepath.Join(directory, "mise/bin/mise"), "/usr/local/bin/mise"); err != nil {
			return err
		}
	}
	if _, err = h.command(ctx, nil, "mise", "-C", hostRoot, "trust", "--yes"); err != nil {
		return err
	}
	_, err = h.command(ctx, []string{"MISE_GITHUB_TOKEN=" + request.GitHubToken}, "mise", "-C", hostRoot, "install", "--system", "--locked")
	return err
}

func (h *hostOps) prepareHost(ctx context.Context, request hostOptions) error {
	if _, err := h.fs.Stat(hostRoot + "/crio.toml"); err == nil {
		r := Runner{Files: stagedNodeConfig{FS: h.fs}}
		if _, err := r.reconcileCRIO(ctx, h.client, true, false); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := h.installOraclePackages(ctx); err != nil {
		return err
	}
	fresh := request.Fresh
	arguments := []string{"-C", hostRoot}
	if fresh {
		arguments = append(arguments, "-E", "fresh")
	}
	arguments = append(arguments, "bootstrap", "--only", "packages,files", "--yes")
	if _, err := h.command(ctx, nil, "mise", arguments...); err != nil {
		return err
	}
	if err := h.configureOracleRuntime(ctx); err != nil {
		return err
	}
	if fresh && request.Node.Provider == config.ProviderESXi {
		kernel, e := h.command(ctx, nil, "uname", "-r")
		if e != nil {
			return e
		}
		if _, e = h.command(ctx, nil, "apt-get", "install", "-y", "linux-modules-extra-"+kernel); e != nil {
			return e
		}
	}
	modules, err := h.fs.ReadFile("/etc/modules-load.d/homelab-node.conf")
	if err != nil {
		return err
	}
	if request.Node.Provider == config.ProviderESXi {
		providerModules, e := h.fs.ReadFile("/etc/modules-load.d/homelab.conf")
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		modules = append(modules, providerModules...)
	}
	for line := range strings.SplitSeq(string(modules), "\n") {
		if name := strings.TrimSpace(strings.SplitN(line, "#", 2)[0]); name != "" {
			if _, err = h.command(ctx, nil, "modprobe", name); err != nil {
				return err
			}
		}
	}
	if _, err = h.command(ctx, nil, "sysctl", "--system"); err != nil {
		return err
	}
	if _, err = h.command(ctx, nil, "swapoff", "-a"); err != nil {
		return err
	}
	fstab, err := h.fs.ReadFile("/etc/fstab")
	if err != nil {
		return err
	}
	lines := strings.Split(string(fstab), "\n")
	changed := false
	for index, line := range lines {
		fields := strings.Fields(line)
		if len(fields) > 2 && !strings.HasPrefix(fields[0], "#") && fields[2] == "swap" {
			lines[index] = "# homelab: " + line
			changed = true
		}
	}
	if changed {
		if err = h.writeFile("/etc/fstab", []byte(strings.Join(lines, "\n")), 0644); err != nil {
			return err
		}
	}
	state, _ := h.command(ctx, nil, "systemctl", "is-enabled", "netfilter-persistent.service")
	if strings.HasPrefix(state, "enabled") || strings.HasPrefix(state, "linked") {
		if _, err = h.command(ctx, nil, "systemctl", "disable", "netfilter-persistent.service"); err != nil {
			return err
		}
	}
	units := []string{"apt-daily.service", "apt-daily-upgrade.service", "apt-daily.timer", "apt-daily-upgrade.timer"}
	if _, err = h.command(ctx, nil, "systemctl", append([]string{"unmask"}, units...)...); err != nil {
		return err
	}
	if _, err = h.command(ctx, nil, "systemctl", "enable", "--now", "unattended-upgrades.service", "apt-daily.timer", "apt-daily-upgrade.timer"); err != nil {
		return err
	}
	for _, path := range []string{hostRoot + "/.mise/tasks", hostRoot + "/install-mise.sh", "/usr/local/sbin/install-homelab-mise", "/usr/local/lib/homelabctl/worker", "/usr/local/sbin/homelab-hcloud-network", "/usr/local/sbin/homelab-esxi-node-ip"} {
		if err = h.fs.RemoveAll(path); err != nil {
			return err
		}
	}
	return nil
}

func (h *hostOps) bootstrapHostFabrik(ctx context.Context, request hostOptions) (map[string]string, error) {
	if _, err := h.fs.Stat("/var/lib/fabrik/claim.json"); os.IsNotExist(err) {
		path, err := h.fs.CreateTemp("/run", "fabrik-bootstrap-")
		if err != nil {
			return nil, err
		}
		defer func() { _ = h.fs.Remove(path) }()
		if err = h.writeFile(path, []byte(request.Kubeconfig), 0600); err != nil {
			return nil, err
		}

		binary, err := h.command(ctx, nil, "mise", "-C", hostRoot, "which", "fabrik")
		if err != nil {
			return nil, err
		}
		_, err = h.command(ctx, []string{"KUBECONFIG=" + path}, binary, "bootstrap", "--bootstrap-link=lo", "--bootstrap-principal="+request.Principal)
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	data, err := h.fs.ReadFile("/var/lib/fabrik/claim.json")
	if err != nil {
		return nil, err
	}
	var claim struct {
		Address string `json:"address"`
	}
	if err = json.Unmarshal(data, &claim); err != nil {
		return nil, err
	}
	return map[string]string{"address": claim.Address}, nil
}

func (h *hostOps) hostCSR(ctx context.Context, name string) (map[string]string, error) {
	if err := h.fs.MkdirAll(enrollmentRoot, 0700); err != nil {
		return nil, err
	}
	key := enrollmentRoot + "/client.key"
	if _, err := h.fs.Stat(key); os.IsNotExist(err) {
		if _, err = h.command(ctx, nil, "openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if err := h.fs.Chmod(key, 0600); err != nil {
		return nil, err
	}
	csr, err := h.command(ctx, nil, "openssl", "req", "-new", "-key", key, "-subj", "/CN=system:node:"+name+"/O=system:nodes")
	if err != nil {
		return nil, err
	}
	return map[string]string{"csr": csr}, nil
}

func (h *hostOps) installHostEnrollment(ctx context.Context, request hostOptions) error {
	if _, err := h.command(ctx, nil, "hostnamectl", "set-hostname", request.Node.Name); err != nil {
		return err
	}
	if err := h.writeFile("/etc/kubernetes/ca.crt", []byte(request.CA), 0644); err != nil {
		return err
	}
	kubeconfig := clientcmdapi.NewConfig()
	kubeconfig.Clusters["homelab"] = &clientcmdapi.Cluster{Server: request.API, CertificateAuthorityData: []byte(request.CA)}
	kubeconfig.AuthInfos["kubelet"] = &clientcmdapi.AuthInfo{ClientCertificateData: []byte(request.Certificate), ClientKey: enrollmentRoot + "/client.key"}
	kubeconfig.Contexts["homelab"] = &clientcmdapi.Context{Cluster: "homelab", AuthInfo: "kubelet"}
	kubeconfig.CurrentContext = "homelab"
	data, err := clientcmd.Write(*kubeconfig)
	if err != nil {
		return err
	}
	if err = h.writeFile("/etc/kubernetes/kubelet.conf", data, 0600); err != nil {
		return err
	}
	data, err = h.fs.ReadFile("/var/lib/kubelet/config.yaml")
	if err != nil {
		return err
	}
	var settings map[string]any
	if err = yaml.Unmarshal(data, &settings); err != nil {
		return err
	}
	settings["clusterDNS"] = []string{request.DNS}
	data, err = yaml.Marshal(settings)
	if err != nil {
		return err
	}
	if err = h.writeFile("/var/lib/kubelet/config.yaml", data, 0644); err != nil {
		return err
	}
	var labels []string
	for name, value := range request.Node.Labels {
		labels = append(labels, name+"="+value)
	}
	slices.Sort(labels)
	provider := uuid.NewSHA1(uuid.NameSpaceDNS, []byte(request.Node.Name+".homelab.sphr2k.io"))
	arguments := fmt.Sprintf("KUBELET_EXTRA_ARGS=\"--hostname-override=%s --node-ip=%s --provider-id=external://%s --node-labels=%s\"\n", request.Node.Name, request.Address, provider, strings.Join(labels, ","))
	return h.writeFile("/etc/default/kubelet", []byte(arguments), 0644)
}
