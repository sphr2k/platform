package gitops

import (
	"reflect"
	"testing"
)

func TestResolveArgoRefreshTargets(t *testing.T) {
	render := RenderResult{Components: []Component{
		{Scope: "apps", Name: "20-demo"},
		{Scope: "platform", Name: "10-storage"},
		{Scope: "platform", Name: "10-storage", SplitPhase: "15-csi-node"},
		{Scope: "platform", Name: "argocd-apps"},
		{Scope: "apps", Name: "30-untouched"},
	}}
	changeSet := ChangeSet{Paths: []string{
		"M\trendered/apps/20-demo/deployments.yaml",
		"M\trendered/platform/10-storage/15-csi-node/daemonsets.yaml",
		"A\trendered/_appset/apps/40-new-app.yaml",
		"D\trendered/_appset/platform/20-removed.yaml",
		"M\trendered/platform/argocd-apps/applicationsets.yaml",
	}}

	got, err := ResolveArgoRefreshTargets(render, changeSet)
	if err != nil {
		t.Fatal(err)
	}
	want := ArgoRefreshTargets{
		Applications:    []string{"demo", "homelab-root", "storage-csi-node"},
		ApplicationSets: []string{"apps", "platform"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ResolveArgoRefreshTargets() = %#v, want %#v", got, want)
	}
}

func TestResolveArgoRefreshTargetsLeavesNewApplicationsToTheirApplicationSet(t *testing.T) {
	render := RenderResult{Components: []Component{{Scope: "apps", Name: "20-existing"}, {Scope: "apps", Name: "30-new"}}}
	changeSet := ChangeSet{Paths: []string{
		"M\trendered/apps/20-existing/deployments.yaml",
		"A\trendered/apps/30-new/deployments.yaml",
		"A\trendered/_appset/apps/30-new.yaml",
	}}

	got, err := ResolveArgoRefreshTargets(render, changeSet)
	if err != nil {
		t.Fatal(err)
	}
	want := ArgoRefreshTargets{Applications: []string{"existing"}, ApplicationSets: []string{"apps"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ResolveArgoRefreshTargets() = %#v, want %#v", got, want)
	}
}
