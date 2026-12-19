package worker

import (
	"fmt"
	"io/fs"
	"strings"

	"github.com/BurntSushi/toml"
	"k8s.io/apimachinery/pkg/util/version"
)

const (
	componentKubelet    = "kubelet"
	componentContainerd = "containerd" // Only recognized to refuse an unprepared runtime migration.
	componentCRIO       = "crio"
	componentRunc       = "runc"
	componentCrictl     = "crictl"
	componentFabrik     = "fabrik"
)

type tool struct {
	Version       string `toml:"version"`
	VersionPrefix string `toml:"version_prefix"`
}
type declaration struct {
	Vars struct {
		MiseVersion string `toml:"mise_version"`
	} `toml:"vars"`
	Tools   map[string]tool   `toml:"tools"`
	Aliases map[string]string `toml:"tool_alias"`
}

func cliVersion(config declaration, name string) (string, error) {
	const backend = "github:sphr2k/homelab-platform-components"
	selected, independent := config.Tools[name]
	if independent {
		if config.Aliases[name] != backend || selected.VersionPrefix != name+"/v" {
			return "", fmt.Errorf("worker tool %s needs its own GitHub alias and version_prefix", name)
		}
	} else if name == componentFabrik {
		selected = config.Tools[backend]
	}
	if _, err := version.ParseSemantic(selected.Version); err != nil || strings.HasPrefix(selected.Version, "v") {
		return "", fmt.Errorf("worker tool %s needs a pinned semantic version", name)
	}
	return selected.Version, nil
}

func desiredVersions(files fs.FS, apiVersion string) (map[string]string, error) {
	b, err := fs.ReadFile(files, "node-config/mise.toml")
	if err != nil {
		return nil, err
	}
	var d declaration
	if _, err = toml.Decode(string(b), &d); err != nil {
		return nil, fmt.Errorf("decode worker mise declaration: %w", err)
	}
	if d.Vars.MiseVersion == "" {
		return nil, fmt.Errorf("worker mise needs a pinned version")
	}
	versions := map[string]string{"mise": d.Vars.MiseVersion}
	for _, name := range []string{componentFabrik} {
		v, err := cliVersion(d, name)
		if err != nil {
			return nil, err
		}
		versions[name] = v
	}
	oracle, err := readOracleDeclaration(files)
	if err != nil {
		return nil, err
	}
	for name, v := range oracle.Packages {
		if name == crioPackageName {
			if _, e := readCRIOPackage(files, crioAPT); e == nil {
				continue
			}
		}
		versions["apt:"+name] = v
	}
	for component, pkg := range map[string]string{componentKubelet: "kubelet-1.37.0", componentCRIO: "cri-o", componentRunc: "runc", componentCrictl: "crictl"} {
		match := hostVersionPattern.FindStringSubmatch(oracle.Packages[pkg])
		if len(match) == 0 {
			return nil, fmt.Errorf("invalid Oracle package version for %s", pkg)
		}
		versions[component] = match[1]
	}

	if !compatibleKubelet(versions[componentKubelet], apiVersion) {
		return nil, fmt.Errorf("kubelet %s is incompatible with control plane %s", versions[componentKubelet], apiVersion)
	}

	// The bootstrap CLI has its own pinned release/lock. A platform bundle tag
	// is not necessarily a CLI release; equality would block a verified join.

	return versions, nil
}
func compatibleKubelet(worker, api string) bool {
	w, e := version.ParseGeneric(worker)
	if e != nil {
		return false
	}
	a, e := version.ParseGeneric(api)
	if e != nil {
		return false
	}
	return w.Major() == a.Major() && w.Minor() <= a.Minor() && a.Minor()-w.Minor() <= 3
}
