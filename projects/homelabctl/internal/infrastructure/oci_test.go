package infrastructure

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/common/resource"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"gopkg.in/yaml.v3"

	"github.com/pulumi/pulumi/sdk/v3/go/common/apitype"
	"github.com/sphr2k/platform/projects/homelabctl/internal/credentials"
)

func TestRejectIncompleteConfigurationBeforeExecution(t *testing.T) {
	if err := Run(context.Background(), Config{}, credentials.OCICredentials{}, StateCredentials{}, false, io.Discard); err == nil {
		t.Fatal("missing configuration must fail before starting Pulumi")
	}
}

func TestRejectNonR2Backend(t *testing.T) {
	for _, backend := range []string{"file:///tmp/state", "https://api.pulumi.com", "s3://bucket"} {
		if err := (Config{BackendURL: backend}).Validate(); err == nil {
			t.Fatalf("accepted backend %q", backend)
		}
	}
}

func TestRejectDestructivePreview(t *testing.T) {
	for _, operation := range []string{"delete", "replace", "create-replacement", "delete-replaced", "import-replacement"} {
		if err := validateChanges(map[apitype.OpType]int{apitype.OpType(operation): 1}); err == nil {
			t.Fatalf("accepted %s", operation)
		}
	}
	if err := validateChanges(map[apitype.OpType]int{"create": 6, "update": 1, "same": 2}); err != nil {
		t.Fatal(err)
	}
}

// A cache must not silently land in the root compartment or become disposable
// with a worker instance.
func TestPersistentCachePlacement(t *testing.T) {
	var c Config
	if err := yaml.Unmarshal([]byte(`cacheVolume:
  availabilityDomain: qAhB:EU-FRANKFURT-1-AD-2
  sizeGiB: 100
`), &c); err != nil {
		t.Fatal(err)
	}
	m := &cacheMocks{}
	if err := pulumi.RunErr(Program(c, credentials.OCICredentials{}), pulumi.WithMocks("homelab-oci", "test", m)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(m.policy, "VOLUME_ATTACHMENT_CREATE") || !strings.Contains(m.policy, "INSTANCE_ATTACH_VOLUME") {
		t.Fatal("worker cache attachment must grant explicit attachment permissions")
	}
	if strings.Contains(m.policy, "request.principal.type = 'cluster'") {
		t.Fatal("pre-join host cache must not grant cluster CSI management permissions")
	}
	if !m.found {
		t.Fatal("persistent cache volume was not registered")
	}
	if m.cache.Inputs["compartmentId"].StringValue() != "spot-workers-id" ||
		m.cache.Inputs["availabilityDomain"].StringValue() != "qAhB:EU-FRANKFURT-1-AD-2" ||
		m.cache.Inputs["sizeInGbs"].StringValue() != "100" {
		t.Fatalf("unexpected cache placement: %v", m.cache.Inputs)
	}
	if m.cache.RegisterRPC == nil || !m.cache.RegisterRPC.GetProtect() {
		t.Fatal("persistent cache must be protected against replacement/deletion")
	}
}

type cacheMocks struct {
	cache  pulumi.MockResourceArgs
	found  bool
	policy string
}

func (m *cacheMocks) Call(args pulumi.MockCallArgs) (resource.PropertyMap, error) {
	return args.Args, nil
}

func (m *cacheMocks) NewResource(args pulumi.MockResourceArgs) (string, resource.PropertyMap, error) {
	if args.TypeToken == "oci:Core/volume:Volume" {
		m.cache, m.found = args, true
	}
	if args.TypeToken == "oci:Identity/policy:Policy" {
		parts := make([]string, 0, len(args.Inputs["statements"].ArrayValue()))
		for _, statement := range args.Inputs["statements"].ArrayValue() {
			parts = append(parts, statement.StringValue())
		}
		m.policy = strings.Join(parts, "\n")
	}
	return args.Name + "-id", args.Inputs, nil
}
