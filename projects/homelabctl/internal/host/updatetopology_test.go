package host

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/homelabctl/internal/inventory"
	"go.yaml.in/yaml/v3"
)

func TestReconcileUpdateTopology(t *testing.T) {
	var i Inventory
	i.Platform = &inventory.Platform{Kubernetes: inventory.Distribution{Version: "1.34"}}
	i.Hosts.Nodes = map[string]Node{"central": {Role: "server", Model: "generic"}, "east": {Role: "agent", Model: "generic"}}
	expected, err := i.updateConfig("east")
	if err != nil {
		t.Fatal(err)
	}
	var live, oem []byte
	writes := 0
	run := func(command string, input []byte) (string, error) {
		if input != nil {
			writes++
			if !strings.Contains(command, "kairos-agent run-stage") || !bytes.HasPrefix(input, []byte("#cloud-config\n")) {
				t.Fatal("missing OEM activation")
			}
			var doc struct {
				Stages struct {
					Boot []struct {
						Files []struct {
							Path, Content string
							Permissions   int
						}
					}
				}
			}
			if err := yaml.Unmarshal(input, &doc); err != nil {
				t.Fatal(err)
			}
			f := doc.Stages.Boot[0].Files[0]
			if f.Path != topologyPath || f.Permissions != 0600 || f.Content != string(expected) {
				t.Fatal("wrong topology")
			}
			live, oem = []byte(f.Content), input
		}
		for path, data := range map[string][]byte{topologyPath: live, "/oem/" + topologyStage: oem} {
			if strings.Contains(command, "sha256sum "+path) {
				if data == nil {
					return "absent", nil
				}
				return fmt.Sprintf("%x  %s", sha256.Sum256(data), path), nil
			}
		}
		return "", nil
	}
	for idx, op := range []string{"diff", "apply", "apply", "apply"} {
		if idx == 3 {
			live = nil
		}
		if err := i.reconcile(t.Context(), "east", op, nil, run, nil, io.Discard); err != nil {
			t.Fatal(err)
		}
		if writes != []int{0, 1, 1, 2}[idx] {
			t.Fatalf("step %d: %d writes", idx, writes)
		}
	}
}
