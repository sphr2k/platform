package hostrecovery

import "testing"

func TestRecoveryPlanRejectsAmbiguousOrCrossProductRequests(t *testing.T) {
	_, artifact, _, _ := cacheFixture(t)
	artifact.Binary = "imageguard"
	valid := Plan{Node: "node-3", NodeUID: "node-uid", ClusterID: "cluster-id", BootID: "boot-id", Product: ImageGuard, Action: Recover, Artifact: artifact}
	if _, err := valid.Effects(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Plan){
		"missing node":          func(p *Plan) { p.Node = "" },
		"missing host instance": func(p *Plan) { p.BootID = "" },
		"missing node identity": func(p *Plan) { p.NodeUID = "" },
		"automatic action":      func(p *Plan) { p.Action = "auto" },
		"wrong product binary":  func(p *Plan) { p.Product = Fabrik },
		"mutable target":        func(p *Plan) { p.Artifact.TargetReference = "registry.example/image:latest" },
		"mutable delivery":      func(p *Plan) { p.Artifact.Reference = "registry.example/cli:latest" },
		"unreviewed executable": func(p *Plan) { p.Artifact.ExpectedSHA256 = "" },
		"missing publisher":     func(p *Plan) { p.Artifact.Trust.Identity = "" },
		"unsupported platform":  func(p *Plan) { p.Artifact.Platform = "darwin/arm64" },
	} {
		t.Run(name, func(t *testing.T) {
			plan := valid
			change(&plan)
			if effects, err := plan.Effects(); err == nil || effects != nil {
				t.Fatal("invalid request yielded an executable plan")
			}
		})
	}
}

func TestRemovalPlanRequiresExplicitImageGuardAction(t *testing.T) {
	_, artifact, _, _ := cacheFixture(t)
	artifact.Binary = "imageguard"
	plan := Plan{Node: "node-3", NodeUID: "uid", ClusterID: "cluster", BootID: "boot", Product: ImageGuard, Action: Remove, Artifact: artifact}
	if _, err := plan.Effects(); err != nil {
		t.Fatal(err)
	}
	plan.Product, plan.Artifact.Binary = MediaStorage, "mediastorage-controller"
	if _, err := plan.Effects(); err == nil {
		t.Fatal("unsupported storage removal accepted")
	}
}
