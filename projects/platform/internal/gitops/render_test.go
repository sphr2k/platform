package gitops

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// app marks a document as App.
const app = "apiVersion: homelab/v1\nkind: App\n"

const testSchema = `package schema

#App: {
	apiVersion!: "homelab/v1"
	kind!:       "App"
	namespace?: string
	applicationAnnotations: [string]: string
	jsonPatches: [...{...}]
	maps: [string]: {size!: int}
	collect?: string
	charts: [string]: {...}
}

#Phase: {
	app:       #App
	wave:      int
	namespace: string
	platform: {...}
	apps: [...{namespace: string, app: {...}}]
	objects: [string]: {...}
	if app.collect != _|_ {
		objects: "\(app.collect)": {
			apiVersion: "v1"
			kind:       "ConfigMap"
			metadata: "name": app.collect
			data: {for a in apps if a.app.maps != _|_ for name, _ in a.app.maps {"\(name)": a.namespace}}
		}
	}
	for name, m in app.maps {
		objects: "\(name)": {
			apiVersion: "v1"
			kind:       "ConfigMap"
			metadata: "name": name
			data: size: "\(m.size) in \(platform.cluster.name)"
		}
	}
}

#Applications: {
	platform: {...}
	components: [...{...}]
	objects: [string]: {...}
	objects: list: {
		apiVersion: "argoproj.io/v1alpha1"
		kind:       "ApplicationSet"
		metadata: name: "apps"
		spec: elements: components
	}
	root: {kind: "Application", metadata: name: "root"}
}
`

func renderTest(t *testing.T, files map[string]string) (string, error) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", "")
	root, output := t.TempDir(), t.TempDir()
	all := map[string]string{
		"platform.yaml":          "cluster: {name: home, ports: [80]}\n",
		"schema/schema.cue":      testSchema,
		"cue.mod/module.cue":     "module: \"example.com/schema@v0\"\nlanguage: version: \"v0.18.0\"\n",
		"cluster/apps/.keep":     "",
		"cluster/platform/.keep": "",
	}
	for name, content := range files {
		all[name] = content
	}
	for name, content := range all {
		if strings.HasSuffix(name, ".keep") {
			if err := os.MkdirAll(filepath.Join(root, filepath.Dir(name)), 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, err := (Renderer{RepoRoot: root}).Render(context.Background(), RenderOptions{Output: output, KubernetesVersion: "1.35"})
	return output, err
}

func readObjects(t *testing.T, path string) map[string]map[string]any {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	documents, err := decodeDocuments(string(content))
	if err != nil {
		t.Fatal(err)
	}
	result := map[string]map[string]any{}
	for _, document := range documents {
		result[document["metadata"].(map[string]any)["name"].(string)] = document
	}
	return result
}

func TestAppCollectsFromOtherComponents(t *testing.T) {
	output, err := renderTest(t, map[string]string{
		"cluster/platform/10-hub/00-hub.yaml": app + "namespace: hub\ncollect: all\n",
		"cluster/apps/10-demo/00-demo.yaml":   app + "namespace: demo\nmaps: {one: {size: 1}}\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	objects := readObjects(t, filepath.Join(output, "rendered/platform/10-hub/configmaps.yaml"))
	if got, want := objects["all"]["data"], map[string]any{"one": "demo"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("collected %v, want %v", got, want)
	}
}

func TestRenderCombinesAppsManifestsChartsAndPatches(t *testing.T) {
	output, err := renderTest(t, map[string]string{
		"cluster/apps/10-demo/00-namespace.yaml": app + "namespace: demo\napplicationAnnotations: {a: b}\n",
		"cluster/apps/10-demo/20-demo.yaml": app + `maps:
  short:
    size: 3
charts:
  local:
    path: chart
jsonPatches:
- target: {kind: ConfigMap, name: plain}
  patch:
  - {op: replace, path: /data/port, value: "81"}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: plain
  annotations: {argocd.argoproj.io/sync-wave: "7"}
data:
  port: "${platform.cluster.ports}"
  script: ${file:run.sh}
  shell: echo ${HOME}
`,
		"cluster/apps/10-demo/files/run.sh": "echo ${platform.cluster.name}\n",
		"chart/Chart.yaml":                  "apiVersion: v2\nname: local\nversion: 1.0.0\n",
		"chart/templates/job.yaml": `apiVersion: batch/v1
kind: Job
metadata:
  name: hook
  annotations: {helm.sh/hook: pre-install}
spec: {template: {spec: {containers: []}}}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(output, "rendered", "apps", "10-demo")
	maps := readObjects(t, filepath.Join(directory, "configmaps.yaml"))
	want := map[string]any{"port": "81", "script": "echo ${platform.cluster.name}\n", "shell": "echo ${HOME}"}
	if got := maps["plain"]["data"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("plain data = %#v", got)
	}
	if got := maps["short"]; !reflect.DeepEqual(got["data"], map[string]any{"size": "3 in home"}) {
		t.Fatalf("short = %#v", got)
	}
	for name, wave := range map[string]string{"plain": "7", "short": "20"} {
		metadata := maps[name]["metadata"].(map[string]any)
		if metadata["namespace"] != "demo" || metadata["annotations"].(map[string]any)["argocd.argoproj.io/sync-wave"] != wave {
			t.Fatalf("%s metadata = %#v", name, metadata)
		}
	}
	if pod := podSpec(readObjects(t, filepath.Join(directory, "jobs.yaml"))["hook"]); pod["hostUsers"] != false {
		t.Fatalf("hook pod = %#v", pod)
	}
	set := readObjects(t, filepath.Join(output, "rendered", "platform", applicationsDir, "applicationsets.yaml"))["apps"]
	elements := set["spec"].(map[string]any)["elements"]
	wantElements := []any{map[string]any{"scope": "apps", "name": "demo", "wave": 100, "path": "rendered/apps/10-demo", "annotations": map[string]any{"a": "b"}}}
	if !reflect.DeepEqual(elements, wantElements) {
		t.Fatalf("elements = %#v", elements)
	}
	if _, err := os.Stat(filepath.Join(output, "root-app.yaml")); err != nil {
		t.Fatal(err)
	}
}

func TestRenderNamesTheSourceLineOfAMistake(t *testing.T) {
	for name, test := range map[string]struct{ content, want string }{
		"unknown field": {app + "maps:\n  a:\n    size: 1\n    sise: 2\n", "20-demo.yaml:6: maps.a.sise: field not allowed"},
		"wrong type":    {app + "maps:\n  a:\n    size: \"1\"\n", "20-demo.yaml:5: maps.a.size: conflicting values"},
		"missing field": {app + "maps:\n  a: {}\n", "20-demo.yaml:4: maps.a.size: field is required"},
		"reference":     {app + "maps:\n  a:\n    size: ${platform.cluster.nmae}\n", "20-demo.yaml:5: platform.cluster.nmae is not in platform.yaml"},
		"key":           {"kind: A\napiVersion: v1\ndata:\n  8080: a\n", "20-demo.yaml:4: quote the key 8080"},
		"no kind":       {"maps: {}\n", "20-demo.yaml:1: a document needs apiVersion and kind"},
		"other kind":    {"apiVersion: homelab/v1\nkind: Route\n", "20-demo.yaml:2: homelab/v1 has only the kind App"},
		"two apps":      {app + "---\n" + app, "20-demo.yaml:4: a file has at most one App document"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := renderTest(t, map[string]string{
				"cluster/platform/10-demo/00-namespace.yaml": app + "namespace: demo\n",
				"cluster/platform/10-demo/20-demo.yaml":      test.content,
			})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestRenderChecksObjectsAgainstTheirSchema(t *testing.T) {
	const crd = `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: widgets.example.com}
spec:
  group: example.com
  scope: Namespaced
  names: {kind: Widget, plural: widgets, singular: widget}
  versions:
  - name: v1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
        required: [spec]
        properties:
          spec:
            type: object
            required: [size]
            properties:
              size: {type: integer, maximum: 5}
              mode: {type: string, enum: [a, b]}
              free: {type: object, x-kubernetes-preserve-unknown-fields: true}
              port: {anyOf: [{type: integer}, {type: string}], x-kubernetes-int-or-string: true}
          status: {type: object, properties: {ready: {type: boolean}}}
`
	widget := func(spec string) string {
		return "apiVersion: example.com/v1\nkind: Widget\nmetadata: {name: w}\nspec: " + spec + "\n"
	}
	for name, test := range map[string]struct{ content, want string }{
		"valid":            {widget("{size: 1, mode: a, free: {any: [1]}, port: http}"), ""},
		"unknown field":    {widget("{size: 1, sise: 2}"), "20-demo.yaml: Widget/w: spec.sise: field not allowed"},
		"missing field":    {widget("{mode: a}"), "Widget/w: spec.size"},
		"enum":             {widget("{size: 1, mode: c}"), "Widget/w: spec.mode"},
		"limit":            {widget("{size: 6}"), "Widget/w: spec.size"},
		"version":          {strings.Replace(widget("{size: 1}"), "/v1", "/v2", 1), "the CRD has no version v2"},
		"built-in valid":   {"apiVersion: v1\nkind: Service\nmetadata: {name: s}\nspec: {ports: [{port: 80, targetPort: http}]}\n", ""},
		"built-in unknown": {"apiVersion: v1\nkind: Service\nmetadata: {name: s}\nspec: {prots: []}\n", `Service/s: unknown field "spec.prots"`},
		"built-in type":    {"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\ndata: {port: 80}\n", "ConfigMap/c: "},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := renderTest(t, map[string]string{
				"cluster/platform/10-demo/00-namespace.yaml": app + "namespace: demo\n",
				"cluster/platform/10-demo/10-crds.yaml":      crd,
				"cluster/platform/10-demo/20-demo.yaml":      test.content,
			})
			if (err == nil) != (test.want == "") || err != nil && !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestReferenceKeepsTheType(t *testing.T) {
	var platform, document yaml.Node
	if err := yaml.Unmarshal([]byte("a: &a [1, true]\nb: *a\n"), &platform); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte("x: ${platform.b}\ny: n-${platform.a}\n"), &document); err != nil {
		t.Fatal(err)
	}
	mapping := document.Content[0]
	r := resolver{platform: platform.Content[0]}
	if err := r.resolve(mapping.Content[1]); err != nil {
		t.Fatal(err)
	}
	var value []any
	if err := mapping.Content[1].Decode(&value); err != nil || !reflect.DeepEqual(value, []any{1, true}) {
		t.Fatalf("value = %#v, %v", value, err)
	}
	if err := r.resolve(mapping.Content[3]); err == nil {
		t.Fatal("a list inside text was accepted")
	}
}

func TestRefreshTargets(t *testing.T) {
	render := RenderResult{Components: []Component{
		{Scope: "apps", Directory: "20-demo", Name: "demo"}, {Scope: "apps", Directory: "30-new", Name: "new"}, {Scope: "platform", Directory: "10-idle", Name: "idle"},
	}}
	got := RefreshTargets(render, ChangeSet{Paths: []string{
		"M\trendered/apps/20-demo/deployments.yaml",
		"A\trendered/apps/30-new/deployments.yaml",
		"M\trendered/platform/argocd-apps/applicationsets.yaml",
	}})
	if want := []string{"demo", rootApplicationName}; !reflect.DeepEqual(got, want) {
		t.Fatalf("RefreshTargets() = %v, want %v", got, want)
	}
}
