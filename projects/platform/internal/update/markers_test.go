package update

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDiscoverMarkersHandlesQuotedValues(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "cluster", "apps", "10-example", "20-example.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	content := `apiVersion: v1
kind: Example
image:
  # update: source=docker dep=ghcr.io/example/app name='Example App'
  tag: "1.2.3"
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
	if marker.Name != "Example App" || marker.Current != "1.2.3" || marker.FieldKind != FieldTag || !marker.Quoted || marker.Line != 5 {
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

func TestDiscoverMarkersReadsChartsAndWorkloadsWithoutComments(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "cluster", "workload.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	content := `charts:
  cilium:
    repo: https://helm.cilium.io
    version: 1.20.2
  operator:
    repo: oci://ghcr.io/example/charts/operator
    version: "2.0.0"
  local:
    path: vendor/chart
workloads:
  echo:
    image: docker.io/hashicorp/http-echo:1.0.0
  built:
    image: ghcr.io/example/app:main
  pinned:
    image: ghcr.io/example/app:1.0.0@sha256:0000000000000000000000000000000000000000000000000000000000000000
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	markers, err := DiscoverMarkers(root)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	var echo Marker
	for _, marker := range markers {
		got = append(got, strings.Join([]string{marker.Name, marker.Datasource, marker.Dependency, marker.Registry, marker.Current}, " "))
		if marker.Name == "echo" {
			echo = marker
		}
	}
	want := []string{
		"cilium helm cilium https://helm.cilium.io 1.20.2",
		"echo docker docker.io/hashicorp/http-echo  1.0.0",
		"operator docker ghcr.io/example/charts/operator  2.0.0",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("markers = %q", got)
	}
	_, err = ApplyChanges(root, []Change{{Marker: echo, Latest: "1.0.1"}})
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
