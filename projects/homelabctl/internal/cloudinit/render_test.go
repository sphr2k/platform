package cloudinit_test

import (
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/homelabctl/internal/cloudinit"
)

func TestMergeAppendsListsAndMergesMappings(t *testing.T) {
	base := cloudinit.Layer{Name: "base", Data: map[string]any{
		"packages": []any{"curl"},
		"write_files": []any{
			map[string]any{"path": "/etc/sysctl.d/99-homelab.conf", "content": "base"},
		},
		"network": map[string]any{"version": 2},
	}}
	overlay := cloudinit.Layer{Name: "esxi", Data: map[string]any{
		"packages": []any{"open-vm-tools"},
		"write_files": []any{
			map[string]any{"path": "/etc/modules-load.d/storage.conf", "content": "dm_thin_pool"},
		},
		"network": map[string]any{"ethernets": map[string]any{"ens192": map[string]any{"dhcp4": false}}},
	}}

	merged, err := cloudinit.Merge(base, overlay)
	if err != nil {
		t.Fatalf("Merge() error = %v", err)
	}
	packages := merged["packages"].([]any)
	if len(packages) != 2 || packages[0] != "curl" || packages[1] != "open-vm-tools" {
		t.Fatalf("packages = %#v", packages)
	}
	files := merged["write_files"].([]any)
	if len(files) != 2 {
		t.Fatalf("write_files = %#v", files)
	}
	network := merged["network"].(map[string]any)
	if network["version"] != 2 || network["ethernets"] == nil {
		t.Fatalf("network = %#v", network)
	}
}

func TestMergeRejectsConflictingScalarOwnership(t *testing.T) {
	_, err := cloudinit.Merge(
		cloudinit.Layer{Name: "base", Data: map[string]any{"timezone": "UTC"}},
		cloudinit.Layer{Name: "provider", Data: map[string]any{"timezone": "Europe/Berlin"}},
	)
	if err == nil || !strings.Contains(err.Error(), "timezone") {
		t.Fatalf("Merge() error = %v, want timezone conflict", err)
	}
}

func TestMergeRejectsDuplicateWriteFilePath(t *testing.T) {
	_, err := cloudinit.Merge(
		cloudinit.Layer{Name: "base", Data: map[string]any{"write_files": []any{map[string]any{"path": "/etc/example", "content": "a"}}}},
		cloudinit.Layer{Name: "provider", Data: map[string]any{"write_files": []any{map[string]any{"path": "/etc/example", "content": "b"}}}},
	)
	if err == nil || !strings.Contains(err.Error(), "/etc/example") {
		t.Fatalf("Merge() error = %v, want duplicate path conflict", err)
	}
}

func TestRenderIsDeterministicCloudConfig(t *testing.T) {
	layers := []cloudinit.Layer{{Name: "base", Data: map[string]any{
		"packages": []any{"curl"},
		"hostname": "node-1",
	}}}

	first, err := cloudinit.Render(layers...)
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	second, err := cloudinit.Render(layers...)
	if err != nil {
		t.Fatalf("Render() second error = %v", err)
	}
	if first != second {
		t.Fatalf("Render() is not deterministic\nfirst:\n%s\nsecond:\n%s", first, second)
	}
	if !strings.HasPrefix(first, "#cloud-config\n") {
		t.Fatalf("Render() = %q, missing cloud-config header", first)
	}
}
