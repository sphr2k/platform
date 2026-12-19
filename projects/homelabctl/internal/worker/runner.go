// Package worker coordinates repository-owned mise host phases and CSR enrollment.
package worker

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	rig "github.com/k0sproject/rig/v2"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/version"
)

// SSH makes both lifecycle and inspection capabilities explicit at construction.
type SSH interface {
	Run(context.Context, string, string, string, []byte, time.Duration) (string, error)
	Rig(context.Context, string, string) (*rig.Client, func(), error)
}
type Runner struct {
	Files       fs.FS
	SSH         SSH
	Kube        *kube.Client
	ExpectedAPI string
	APIVersion  string
	Recover     bool
	Enroll      bool
	Timeout     time.Duration
}
type Inspection struct {
	CAHash    string            `json:"caHash"`
	ClaimName string            `json:"claimName"`
	ClaimUID  string            `json:"claimUID"`
	Serving   bool              `json:"serving"`
	Versions  map[string]string `json:"versions"`
	API       string            `json:"api"`
	Address   string            `json:"address"`
	Files     []string          `json:"files"`
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
func (r *Runner) run(ctx context.Context, n config.Node, host, command string, input []byte) (string, error) {
	t := r.Timeout
	if t <= 0 {
		t = 10 * time.Minute
	}
	phaseCtx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	return r.SSH.Run(phaseCtx, host, n.Auth.Username, command, input, t)
}
func (r *Runner) Inspect(ctx context.Context, n config.Node, host string) (Inspection, error) {
	var d struct {
		Bootstrap struct {
			Files map[string]struct {
				Source string `toml:"source"`
			} `toml:"files"`
		} `toml:"bootstrap"`
	}
	b, err := fs.ReadFile(r.Files, "node-config/mise.toml")
	if err != nil {
		return Inspection{}, err
	}
	if _, err = toml.Decode(string(b), &d); err != nil {
		return Inspection{}, err
	}
	hashes := map[string]string{}
	for path, f := range d.Bootstrap.Files {
		b, e := fs.ReadFile(r.Files, "node-config/"+f.Source)
		if e != nil {
			return Inspection{}, e
		}
		h := sha256.Sum256(b)
		hashes[path] = hex.EncodeToString(h[:])
	}

	if crio, e := readCRIOPackage(r.Files, crioAPT); e == nil {
		for target, source := range crio.sources(crioAPT) {
			b, e := fs.ReadFile(r.Files, "node-config/"+source)
			if e != nil {
				return Inspection{}, e
			}
			sum := sha256.Sum256(b)
			hashes[target] = hex.EncodeToString(sum[:])
		}
	} else if !errors.Is(e, fs.ErrNotExist) {
		return Inspection{}, e
	}

	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client, release, err := r.SSH.Rig(ctx, host, n.Auth.Username)
	if err != nil {
		return Inspection{}, err
	}
	defer release()
	reader := remoteHost{client: client.Sudo()}
	info, err := inspectHost(ctx, reader, hashes, "")
	if err != nil {
		return info, err
	}
	oracle, err := readOracleDeclaration(r.Files)
	if err != nil {
		return info, err
	}
	for name := range oracle.Packages {
		out, e := reader.Run(ctx, "dpkg-query", "-W", "-f=${Version} ${db:Status-Status}", name)
		if e == nil && strings.HasSuffix(out, " installed") {
			info.Versions["apt:"+name] = strings.TrimSuffix(out, " installed")
		}
	}
	if state, _ := reader.Run(ctx, "systemctl", "is-enabled", "oke.service"); strings.TrimSpace(state) != "masked" {
		info.Files = append(info.Files, "/etc/systemd/system/oke.service")
	}
	if _, e := reader.Run(ctx, "test", "-e", "/etc/systemd/system/kubelet.service.d/10-args.conf"); e == nil {
		info.Files = append(info.Files, "/etc/systemd/system/kubelet.service.d/10-args.conf")
	}

	for _, name := range []string{componentCRIO, componentKubelet} {
		if _, e := reader.Run(ctx, "systemctl", "is-active", "--quiet", name); e != nil {
			info.Files = append(info.Files, name+" service inactive")
		}
	}
	for _, path := range []string{"/etc/cni/net.d/100-crio-bridge.conf", "/etc/cni/net.d/200-loopback.conf"} {
		if _, e := reader.Run(ctx, "test", "-e", path); e == nil {
			info.Files = append(info.Files, path)
		}
	}
	for _, name := range []string{"macvlan", "host-local", "loopback"} {
		args := []string{"/opt/cni/bin/" + name, "-ef", "/usr/lib/cni/" + name}
		// Cilium installs its own executable loopback plugin; do not fight it.
		if name == "loopback" {
			args = []string{"-x", "/opt/cni/bin/loopback"}
		}
		if _, e := reader.Run(ctx, "test", args...); e != nil {
			info.Files = append(info.Files, "/opt/cni/bin/"+name)
		}
	}

	if data, e := reader.Read(ctx, "/var/lib/kubelet/config.yaml"); e == nil && !strings.Contains(string(data), "unix:///run/crio/crio.sock") {
		info.Files = append(info.Files, "/var/lib/kubelet/config.yaml")
	}
	return info, nil
}

func (r *Runner) Check(ctx context.Context, n config.Node, host string) ([]string, error) {
	wanted, err := desiredVersions(r.Files, r.APIVersion)
	if err != nil {
		return nil, err
	}
	info, err := r.Inspect(ctx, n, host)
	if err != nil {
		return nil, err
	}
	api, ca, err := r.Connection()
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(ca)
	if info.API == api && info.CAHash != hex.EncodeToString(hash[:]) {
		return nil, fmt.Errorf("existing worker CA differs from selected cluster")
	}
	if info.ClaimName != "" {
		claim, e := r.Kube.Dynamic().Resource(schema.GroupVersionResource{Group: "fabrik.homelab.sphr2k.io", Version: "v1alpha1", Resource: "fabrikaddressclaims"}).Get(ctx, info.ClaimName, metav1.GetOptions{})
		if e != nil || string(claim.GetUID()) != info.ClaimUID {
			return nil, fmt.Errorf("existing Fabrik claim does not belong to selected cluster; refuse reuse")
		}
	}
	if (info.API != api || info.ClaimName == "") && !r.Enroll {
		return nil, fmt.Errorf("node %s has missing/different cluster identity; use --enroll explicitly", n.Name)
	}

	if info.Versions[componentContainerd] != "" {
		return nil, fmt.Errorf("containerd is still installed; run the one-time cleanup before applying CRI-O")
	}
	retainNewerCRIO(info, wanted)
	ignoreJoinedBootstrapVersion(wanted, info, api)
	for _, name := range []string{componentCRIO, componentRunc} {
		if current := info.Versions[name]; current != "" {
			active, e := version.ParseGeneric(current)
			if e != nil {
				return nil, e
			}
			target, _ := version.ParseGeneric(wanted[name])
			if target.LessThan(active) {
				return nil, fmt.Errorf("refuse implicit %s runtime downgrade from %s to %s", name, current, wanted[name])
			}
		}
	}
	if info.API == api {
		node, e := r.Kube.GetNode(ctx, n.Name)
		if e != nil || !kube.NodeInfoOf(node).Ready {
			info.Files = append(info.Files, "node readiness verification")
		}
	}
	changes := append([]string{}, info.Files...)
	if r.Recover {
		changes = append(changes, "explicit kubelet recovery")
	}
	if !info.Serving {
		changes = append(changes, "serving certificate verification")
	}
	if info.API != api || info.ClaimName == "" {
		changes = append(changes, "enrollment")
	}
	changes = append(changes, versionChanges(info.Versions, wanted)...)
	sort.Strings(changes)
	return changes, nil
}

// The bootstrap CLI is needed to establish a claim, not to converge the
// Kubernetes-owned dataplane on an already joined worker.
func ignoreJoinedBootstrapVersion(wanted map[string]string, current Inspection, api string) {
	if api != "" && current.API == api && current.ClaimName != "" {
		delete(wanted, componentFabrik)
	}
}

// versionChanges describes the operator-managed tools, not Kubernetes-owned services.
func versionChanges(current, wanted map[string]string) []string {
	var changes []string
	for tool, target := range wanted {
		if current[tool] == target {
			continue
		}
		label := tool
		if tool == componentFabrik {
			label = "Fabrik bootstrap CLI (not dataplane)"
		}
		changes = append(changes, label+": "+current[tool]+" -> "+target)
	}
	return changes
}

func (r *Runner) stage(ctx context.Context, n config.Node, host string) error {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, root := range []string{"mise.toml", "mise.lock", "mise.fresh.toml", "oracle.toml", "crio.toml", "files"} {
		err := fs.WalkDir(r.Files, "node-config/"+root, func(path string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if d.IsDir() {
				return nil
			}
			data, e := fs.ReadFile(r.Files, path)
			if e != nil {
				return e
			}
			name := strings.TrimPrefix(path, "node-config/")
			mode := int64(0644)

			if e = tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(data))}); e != nil {
				return e
			}
			_, e = tw.Write(data)
			return e
		})
		if err != nil {
			if root == "crio.toml" && errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}

	if _, err := r.run(ctx, n, host, "sudo -n install -d -m 755 "+hostRoot, nil); err != nil {
		return err
	}
	_, err := r.run(ctx, n, host, "sudo -n tar -xf - -C /etc/homelab-node", b.Bytes())
	if err != nil {
		return err
	}
	return nil
}

func (r *Runner) Apply(ctx context.Context, n config.Node, host string) error {
	if r.Recover {
		_, err := r.hostPhase(ctx, n, host, hostOptions{Action: hostRecover, Components: []string{componentKubelet}})
		return err
	}
	wanted, err := desiredVersions(r.Files, r.APIVersion)
	if err != nil {
		return err
	}
	before, err := r.Inspect(ctx, n, host)
	if err != nil {
		return err
	}
	api, _, err := r.Connection()
	if err != nil {
		return err
	}
	if (before.API != api || before.ClaimName == "") && !r.Enroll {
		return fmt.Errorf("node %s needs explicit --enroll", n.Name)
	}
	ignoreJoinedBootstrapVersion(wanted, before, api)
	changes, err := r.Check(ctx, n, host)
	if err != nil {
		return err
	}
	if len(changes) == 0 {
		return nil
	}
	if err = r.stage(ctx, n, host); err != nil {
		return err
	}
	token := os.Getenv("MISE_GITHUB_TOKEN")
	if token == "" {
		if b, e := exec.CommandContext(ctx, "gh", "auth", "token").Output(); e == nil {
			token = strings.TrimSpace(string(b))
		}
	}

	var metadata struct {
		Vars struct {
			MiseVersion       string `toml:"mise_version"`
			MiseChecksumArm64 string `toml:"mise_checksum_arm64"`
			MiseChecksumX64   string `toml:"mise_checksum_x64"`
		} `toml:"vars"`
	}
	declaration, err := fs.ReadFile(r.Files, "node-config/mise.toml")
	if err != nil {
		return err
	}
	if _, err = toml.Decode(string(declaration), &metadata); err != nil {
		return err
	}
	if _, err = r.hostPhase(ctx, n, host, hostOptions{Action: hostInstall, MiseVersion: metadata.Vars.MiseVersion, MiseChecksums: map[string]string{architectureArm64: metadata.Vars.MiseChecksumArm64, "x64": metadata.Vars.MiseChecksumX64}, GitHubToken: token}); err != nil {
		return err
	}
	fresh := before.API == "" && before.Versions[componentKubelet] == ""
	if !fresh {
		if _, err = r.hostPhase(ctx, n, host, hostOptions{Action: hostCheckpoint}); err != nil {
			return err
		}
	}

	if _, err = r.hostPhase(ctx, n, host, hostOptions{Action: hostPrepare, Fresh: fresh, Node: n}); err != nil {
		return err
	}
	retainNewerCRIO(before, wanted)
	changed := activationComponents(before, wanted, fresh)
	if fresh {
		if _, err = r.hostPhase(ctx, n, host, hostOptions{Action: hostActivate, Components: []string{componentRunc, componentCrictl, componentFabrik, componentCRIO}}); err != nil {
			return err
		}
	}
	if before.API != api || before.ClaimName == "" {
		if err = r.enroll(ctx, n, host); err != nil {
			return err
		}
	}
	if len(changed) > 0 {
		if _, err = r.hostPhase(ctx, n, host, hostOptions{Action: hostActivate, Components: changed}); err != nil {
			if !fresh {
				return r.recover(ctx, n, host, changed, err)
			}
			return err
		}
	}
	activated, inspectErr := r.Inspect(ctx, n, host)
	if inspectErr != nil {
		return r.recover(ctx, n, host, changed, inspectErr)
	}
	if err = r.verify(ctx, n, activated.Address); err != nil {
		if !fresh {
			return r.recover(ctx, n, host, changed, err)
		}
		return err
	}
	return nil
}
func contains(v []string, s string) bool {
	return slices.Contains(v, s)
}

func (r *Runner) recover(ctx context.Context, n config.Node, host string, changed []string, cause error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	_, err := r.hostPhase(ctx, n, host, hostOptions{Action: hostRecover, Components: changed})
	if err != nil {
		return fmt.Errorf("activation failed: %w; recovery failed: %v", cause, err)
	}
	return fmt.Errorf("activation failed: %w; previous configuration and mise binaries restored; Oracle packages were not rolled back", cause)
}

// Bootstrap is only called after provider creation or explicit replacement.
func (r *Runner) Bootstrap(ctx context.Context, n config.Node, host string) error {
	clone := *r
	clone.Enroll = true
	return clone.Apply(ctx, n, host)
}

func activationComponents(before Inspection, wanted map[string]string, fresh bool) []string {
	if fresh {
		return []string{componentKubelet}
	}
	var changed []string
	for _, name := range []string{componentRunc, componentCrictl, componentFabrik, componentCRIO, componentKubelet} {
		if target, required := wanted[name]; required && before.Versions[name] != target {
			changed = append(changed, name)
		}
	}
	for key, v := range wanted {
		if !strings.HasPrefix(key, "apt:") || before.Versions[key] == v {
			continue
		}
		component := componentCRIO
		switch strings.TrimPrefix(key, "apt:") {
		case "kubelet-1.37.0":
			component = componentKubelet
		case "crictl":
			continue
		}
		if !contains(changed, component) {
			changed = append(changed, component)
		}
	}
	for _, path := range before.Files {
		component := ""
		if strings.Contains(path, "kubelet") {
			component = componentKubelet
		}
		if strings.Contains(path, "/crio/") || strings.Contains(path, "/containers/") || strings.Contains(path, "/cni/") || path == "crio service inactive" {
			component = componentCRIO
		}
		if component != "" && !contains(changed, component) {
			changed = append(changed, component)
		}
	}
	var ordered []string
	for _, name := range []string{componentRunc, componentCrictl, componentFabrik, componentCRIO, componentKubelet} {
		if contains(changed, name) {
			ordered = append(ordered, name)
		}
	}
	return ordered
}
