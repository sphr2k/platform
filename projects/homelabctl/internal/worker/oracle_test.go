package worker

import (
	"github.com/BurntSushi/toml"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
)

func TestOracleDeclarationReplacesMiseRuntime(t *testing.T) {
	files := fstest.MapFS{
		"node-config/mise.toml": {Data: []byte(`[vars]
mise_version = "2026.10.4"
[tools."github:sphr2k/homelab-platform-components"]
version = "0.89.0"
`)},
		"node-config/oracle.toml": {Data: []byte(`[packages]
"oci-oke-node-all-1.37.0" = "58.58.f66b9b089e5"
"kubelet-1.37.0" = "1.37.0-1.2537534dc09"
"cri-o" = "1.36.3-48.c6cc2c5b5b6"
"runc" = "1.5.1-168.5e26966d33d"
"crictl" = "1.36.0-266.c6e27ecb30b"
`)},
		"vendir.yml": {Data: []byte(`directories:
- contents:
  - imgpkgBundle:
      image: ghcr.io/sphr2k/homelab-platform-components-bundle
      tagSelection:
        semver:
          constraints: '=0.89.0'
`)},
	}
	got, err := desiredVersions(files, "1.37.0")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"kubelet": "1.37.0", "crio": "1.36.3", "runc": "1.5.1", "crictl": "1.36.0", "apt:cri-o": "1.36.3-48.c6cc2c5b5b6"} {
		if got[name] != want {
			t.Errorf("%s: got %q want %q", name, got[name], want)
		}
	}
	if _, ok := got["containerd"]; ok {
		t.Fatal("containerd still required")
	}
}

func TestCRIOConfigChangeRestartsOnlyRuntime(t *testing.T) {
	versions := map[string]string{"kubelet": "1.37.0", "crio": "1.36.3", "fabrik": "0.89.0"}
	changed := activationComponents(Inspection{Versions: versions, Files: []string{"/etc/crio/crio.conf.d/99-homelab.conf"}}, versions, false)
	if len(changed) != 1 || changed[0] != "crio" {
		t.Fatalf("activation=%v", changed)
	}
}

func TestOracleKubeletPackageRevisionDoesNotRestartRuntime(t *testing.T) {
	before := map[string]string{"kubelet": "1.37.0", "crio": "1.36.3", "apt:kubelet-1.37.0": "1.37.0-old"}
	wanted := map[string]string{"kubelet": "1.37.0", "crio": "1.36.3", "apt:kubelet-1.37.0": "1.37.0-new"}
	changed := activationComponents(Inspection{Versions: before}, wanted, false)
	if len(changed) != 1 || changed[0] != componentKubelet {
		t.Fatalf("activation=%v", changed)
	}
}

func TestOracleDiagnosticPackageRevisionDoesNotRestartServices(t *testing.T) {
	before := map[string]string{"kubelet": "1.37.0", "crio": "1.36.3", "apt:crictl": "1.36.0-old"}
	wanted := map[string]string{"kubelet": "1.37.0", "crio": "1.36.3", "apt:crictl": "1.36.0-new"}
	changed := activationComponents(Inspection{Versions: before}, wanted, false)
	if len(changed) != 0 {
		t.Fatalf("activation=%v", changed)
	}
}

func TestPreparedHomelabOracleDeclaration(t *testing.T) {
	root := os.Getenv("HOMELAB_REPO_ROOT")
	if root == "" {
		t.Skip("set HOMELAB_REPO_ROOT for the cross-repository declaration check")
	}
	files := os.DirFS(root)
	wanted, err := desiredVersions(files, "1.37.0")
	if err != nil {
		t.Fatal(err)
	}
	if wanted[componentCRIO] != crioTestTarget || wanted[componentKubelet] != "1.37.0" {
		t.Fatalf("versions=%v", wanted)
	}
	var declaration struct {
		Bootstrap struct {
			Files map[string]struct {
				Source string `toml:"source"`
			} `toml:"files"`
		} `toml:"bootstrap"`
	}
	for _, path := range []string{"node-config/mise.toml", "node-config/mise.fresh.toml"} {
		data, err := fs.ReadFile(files, path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = toml.Decode(string(data), &declaration); err != nil {
			t.Fatal(err)
		}
		for target, f := range declaration.Bootstrap.Files {
			if _, err = fs.ReadFile(files, "node-config/"+f.Source); err != nil {
				t.Errorf("%s: %v", target, err)
			}
		}
	}
}

func TestInactiveCRIOStartsBeforeKubelet(t *testing.T) {
	wanted := map[string]string{componentCRIO: "1.36.3", componentKubelet: "1.37.0"}
	before := Inspection{Versions: map[string]string{componentCRIO: "1.36.3"}, Files: []string{"crio service inactive"}}
	changed := activationComponents(before, wanted, false)
	if len(changed) != 2 || changed[0] != componentCRIO || changed[1] != componentKubelet {
		t.Fatalf("activation order=%v", changed)
	}
}

func TestRegistryAliasChangeRestartsOnlyCRIO(t *testing.T) {
	versions := map[string]string{componentCRIO: "1.36.3", componentKubelet: "1.37.0"}
	changed := activationComponents(Inspection{Versions: versions, Files: []string{"/etc/containers/registries.conf.d/99-homelab-shortnames.conf"}}, versions, false)
	if len(changed) != 1 || changed[0] != componentCRIO {
		t.Fatalf("activation=%v", changed)
	}
}
