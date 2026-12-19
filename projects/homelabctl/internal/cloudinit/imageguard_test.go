package cloudinit

import (
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"strings"
	"testing"
	"testing/fstest"
)

func TestOKELeavesFirstInstallationToNodePod(t *testing.T) {
	files := fstest.MapFS{
		"node-config/cloud-init/base.yaml": {Data: []byte("write_files: []\n")},
		"node-config/cloud-init/oke.yaml":  {Data: []byte("runcmd:\n  - bash /var/run/oke-init.sh\n")},
	}
	out, err := NewNodeRenderer(files).RenderOKE(config.Node{Name: "worker"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "bash /var/run/oke-init.sh") {
		t.Fatal("provider initialization lost")
	}
	for _, forbidden := range []string{"imageguard", "bootstrap-ready", "releases/download", "ConditionPathExists"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("unexpected pre-installation dependency %q", forbidden)
		}
	}
}
