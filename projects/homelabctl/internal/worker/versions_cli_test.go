package worker

import (
	"fmt"
	"testing"
	"testing/fstest"

	"github.com/BurntSushi/toml"
)

func TestIndependentCLIVersions(t *testing.T) {
	for _, name := range []string{"homelabctl", "resourcectl", "policyopsctl", "fabrikctl", "fabrik"} {
		for _, pin := range []string{"0.103.3", "0.103.4", "1.2.3"} {
			t.Run(name+"/"+pin, func(t *testing.T) {
				var config declaration
				_, err := toml.Decode(fmt.Sprintf(`[tool_alias]
%s = "github:sphr2k/homelab-platform-components"
[tools.%s]
version = %q
version_prefix = %q
`, name, name, pin, name+"/v"), &config)
				if err != nil {
					t.Fatal(err)
				}
				got, err := cliVersion(config, name)
				if err != nil || got != pin {
					t.Fatalf("got %q, %v; want %q", got, err, pin)
				}
			})
		}
	}
}

func TestIndependentCLIVersionRejectsIncorrectIdentity(t *testing.T) {
	for _, config := range []string{
		`[tool_alias]
fabrik = "github:other/repo"
[tools.fabrik]
version = "0.103.3"
version_prefix = "fabrik/v"`,
		`[tool_alias]
fabrik = "github:sphr2k/homelab-platform-components"
[tools.fabrik]
version = "0.103.3"
version_prefix = "fabrikctl/v"`,
		`[tool_alias]
fabrik = "github:sphr2k/homelab-platform-components"
[tools.fabrik]
version = "latest"
version_prefix = "fabrik/v"`,
	} {
		var parsed declaration
		if _, err := toml.Decode(config, &parsed); err != nil {
			t.Fatal(err)
		}
		if _, err := cliVersion(parsed, "fabrik"); err == nil {
			t.Fatal("accepted incorrect CLI identity or unpinned version")
		}
	}
}

func TestLegacyFabrikVersionRemainsUsable(t *testing.T) {
	config := declaration{Tools: map[string]tool{"github:sphr2k/homelab-platform-components": {Version: "0.89.0"}}}
	got, err := cliVersion(config, "fabrik")
	if err != nil || got != "0.89.0" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestDesiredVersionsUsesIndependentFabrikPin(t *testing.T) {
	files := fstest.MapFS{
		"node-config/mise.toml": {Data: []byte(`[vars]
mise_version = "2026.10.4"
[tool_alias]
fabrik = "github:sphr2k/homelab-platform-components"
[tools.fabrik]
version = "0.103.4"
version_prefix = "fabrik/v"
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
	}
	got, err := desiredVersions(files, "1.37.0")
	if err != nil || got[componentFabrik] != "0.103.4" {
		t.Fatalf("versions=%v, error=%v", got, err)
	}
}
