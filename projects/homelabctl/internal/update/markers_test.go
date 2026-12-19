package update

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiscoverMarkersHandlesKluctlTemplatesAndQuotedValues(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "kluctl", "apps", "10-example", "workloads.jinja.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	content := `{% for location in [
  {"name": "cloud"}
] %}
image:
  # update: source=docker dep=ghcr.io/example/app name='Example App'
  tag: "1.2.3"
{% endfor %}
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	markers, err := DiscoverMarkers(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(markers) != 1 {
		t.Fatalf("markers = %#v", markers)
	}
	marker := markers[0]
	if marker.Name != "Example App" || marker.Current != "1.2.3" || marker.FieldKind != FieldTag || !marker.Quoted || marker.Line != 6 {
		t.Fatalf("marker = %#v", marker)
	}
}

func TestDiscoverMarkersIncludesVendirGitRefs(t *testing.T) {
	root := t.TempDir()
	content := `directories:
  - path: vendor/crds/example
    contents:
      - git:
          url: https://github.com/example/project.git
          # update: source=git dep=https://github.com/example/project.git name=ExampleCRD
          ref: v1.2.3
`
	if err := os.WriteFile(filepath.Join(root, "vendir.yml"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	markers, err := DiscoverMarkers(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(markers) != 1 {
		t.Fatalf("markers = %#v", markers)
	}
	marker := markers[0]
	if marker.Name != "ExampleCRD" || marker.Current != "v1.2.3" || marker.FieldKind != FieldRef || marker.File != "vendir.yml" {
		t.Fatalf("marker = %#v", marker)
	}
}

func TestBuildManifestUsesNativeUpdatecliSources(t *testing.T) {
	markers := []Marker{{
		SourceID: "source001-example", Name: "Example", Datasource: "docker",
		Dependency: "ghcr.io/example/app", Current: "1.2.3",
	}}

	manifest, err := BuildManifest(markers)
	if err != nil {
		t.Fatal(err)
	}
	text := string(manifest)
	for _, want := range []string{"name: Homelab Updatecli", "kind: dockerimage", "image: ghcr.io/example/app", "regex/semver"} {
		if !strings.Contains(text, want) {
			t.Fatalf("manifest missing %q:\n%s", want, text)
		}
	}
}

func TestBuildManifestUsesGitTagsForVendirRefs(t *testing.T) {
	markers := []Marker{{
		SourceID: "source001-example-crd", Name: "ExampleCRD", Datasource: "git",
		Dependency: "https://github.com/example/project.git", Current: "v1.2.3", FieldKind: FieldRef,
	}}

	manifest, err := BuildManifest(markers)
	if err != nil {
		t.Fatal(err)
	}
	text := string(manifest)
	for _, want := range []string{"kind: gittag", "url: https://github.com/example/project.git", "lsremote: true"} {
		if !strings.Contains(text, want) {
			t.Fatalf("manifest missing %q:\n%s", want, text)
		}
	}
}

func TestDiscoverMarkersSkipsVersionExpressionsAndReadsDockerHubReferences(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "kluctl", "workload.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	content := `# update: source=helm dep=cilium name=Cilium registry=https://helm.cilium.io
chartVersion: "{{ targets[target.name].ciliumChartVersion | default('1.20.2') }}"
# update: source=helm dep=coredns name=CoreDNS registry=https://coredns.github.io/helm
chartVersion: "{{ targets[target.name].coredns.chartVersion }}"
# update: source=docker dep=hashicorp/http-echo name=HTTPEcho
image: docker.io/hashicorp/http-echo:1.0.0
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	markers, err := DiscoverMarkers(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(markers) != 1 || markers[0].Current != "1.0.0" || markers[0].FieldKind != FieldImageRef {
		t.Fatalf("markers = %#v", markers)
	}
	_, err = ApplyChanges(root, []Change{{Marker: markers[0], Latest: "1.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(updated) != strings.Replace(content, "http-echo:1.0.0", "http-echo:1.0.1", 1) {
		t.Fatalf("unexpected updated content: %s", updated)
	}
}
