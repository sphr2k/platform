package gitops

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRenderHardensPods(t *testing.T) {
	output, err := renderTest(t, map[string]string{
		exceptionsFile: "Deployment/excepted: [hostUsers, runAsNonRoot, seccompProfile, readOnlyRootFilesystem, allowPrivilegeEscalation, capabilities]\n",
		"cluster/apps/10-demo/20-demo.yaml": `apiVersion: apps/v1
kind: Deployment
metadata: {name: open}
spec: {template: {spec: {initContainers: [{name: init}], containers: [{name: main}]}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: excepted}
spec: {template: {spec: {containers: [{name: main}]}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: explicit}
spec:
  template:
    spec:
      hostUsers: true
      securityContext: {runAsNonRoot: false, seccompProfile: {type: Unconfined}}
      containers:
      - name: main
        securityContext: {readOnlyRootFilesystem: false, allowPrivilegeEscalation: true, capabilities: {add: [NET_ADMIN]}}
      - name: privileged
        securityContext: {privileged: true}
---
apiVersion: v1
kind: Pod
metadata: {name: single}
spec: {containers: [{name: main}]}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(output, "rendered/apps/10-demo")
	workloads := readObjects(t, filepath.Join(directory, "deployments.yaml"))
	drop := map[string]any{"drop": []any{"ALL"}}
	hardened := map[string]any{
		"runAsNonRoot": true, "seccompProfile": map[string]any{"type": "RuntimeDefault"},
		"readOnlyRootFilesystem": true, "allowPrivilegeEscalation": false, "capabilities": drop,
	}
	for name, test := range map[string]struct {
		object map[string]any
		want   map[string]any
	}{
		"open": {workloads["open"], map[string]any{
			"hostUsers":      false,
			"initContainers": []any{map[string]any{"name": "init", "securityContext": hardened}},
			"containers":     []any{map[string]any{"name": "main", "securityContext": hardened}},
		}},
		"excepted": {workloads["excepted"], map[string]any{"containers": []any{map[string]any{"name": "main"}}}},
		"explicit": {workloads["explicit"], map[string]any{
			"hostUsers":       true,
			"securityContext": map[string]any{"runAsNonRoot": false, "seccompProfile": map[string]any{"type": "Unconfined"}},
			"containers": []any{
				map[string]any{"name": "main", "securityContext": map[string]any{
					"readOnlyRootFilesystem": false, "allowPrivilegeEscalation": true,
					"capabilities": map[string]any{"add": []any{"NET_ADMIN"}, "drop": []any{"ALL"}},
				}},
				map[string]any{"name": "privileged", "securityContext": map[string]any{"privileged": true}},
			},
		}},
		"single": {readObjects(t, filepath.Join(directory, "pods.yaml"))["single"], map[string]any{
			"hostUsers":  false,
			"containers": []any{map[string]any{"name": "main", "securityContext": hardened}},
		}},
	} {
		if got := podSpec(test.object); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s pod = %#v", name, got)
		}
	}
}

func TestRenderRejectsUnknownHardeningException(t *testing.T) {
	_, err := renderTest(t, map[string]string{exceptionsFile: "Deployment/a: [hostUser]\n"})
	if err == nil || !strings.Contains(err.Error(), `Deployment/a: unknown default "hostUser"`) {
		t.Fatalf("error = %v", err)
	}
}
