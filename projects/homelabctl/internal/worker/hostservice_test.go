package worker

import (
	"fmt"
	"strings"
	"testing"

	rig "github.com/k0sproject/rig/v2"
	"github.com/k0sproject/rig/v2/rigtest"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/hostrecovery"
)

func TestHostServiceInspectionReadsOnlyPlatformAndBoot(t *testing.T) {
	mock := rigtest.NewMockRunner()
	mock.AddCommand(func(command string) bool { return command == "uname -s" }, func(a *rigtest.A) error { _, err := fmt.Fprint(a.Stdout, "Linux\n"); return err })
	mock.AddCommand(func(command string) bool { return command == "uname -m" }, func(a *rigtest.A) error { _, err := fmt.Fprint(a.Stdout, "aarch64\n"); return err })
	mock.AddCommand(func(command string) bool { return command == "cat /proc/sys/kernel/random/boot_id" }, func(a *rigtest.A) error { _, err := fmt.Fprint(a.Stdout, "current-boot\n"); return err })
	client, err := rig.NewClient(rig.WithConnection(mock.MockConnection), rig.WithRunner(mock))
	if err != nil {
		t.Fatal(err)
	}
	host := hostOps{client: client}
	instance, err := host.hostServiceInstance(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if instance.Platform != "linux/arm64" || instance.BootID != "current-boot" || len(mock.Commands()) != 3 {
		t.Fatal("inspection changed host or guessed its identity")
	}
}

func TestHostServiceRejectsInvalidOrCrossNodePlanBeforeResolution(t *testing.T) {
	runner := Runner{}
	plan := hostrecovery.Plan{Node: "node-3", NodeUID: "uid", ClusterID: "cluster", BootID: "boot", Product: hostrecovery.ImageGuard, Action: hostrecovery.Recover, Artifact: hostrecovery.Request{Reference: "ghcr.io/sphr2k/cli/imageguard@sha256:" + strings.Repeat("a", 64), TargetReference: "ghcr.io/sphr2k/imageguard@sha256:" + strings.Repeat("b", 64), Platform: "linux/arm64", Binary: "imageguard", ExpectedSHA256: strings.Repeat("c", 64), Trust: hostrecovery.Trust{Issuer: "https://agent.buildkite.com", Identity: "https://buildkite.com/sphr2k/homelab-platform-components"}}}
	_, err := runner.ApplyHostService(t.Context(), config.Node{Name: "other-node"}, "management", plan, hostrecovery.Resolver{}, HostServiceInputs{PolicySeed: []byte("seed")})
	if err == nil || !strings.Contains(err.Error(), "another node") {
		t.Fatalf("cross-node input progressed to artifact/transport: %v", err)
	}
	_, err = runner.ApplyHostService(t.Context(), config.Node{Name: plan.Node}, "management", plan, hostrecovery.Resolver{}, HostServiceInputs{})
	if err == nil || !strings.Contains(err.Error(), "policy seed") {
		t.Fatalf("missing policy progressed to artifact/transport: %v", err)
	}
}
