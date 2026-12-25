package homelab

import (
	"bytes"
	"context"
	"strings"
	"testing"

	charmrender "github.com/sphr2k/charmcli/render"
	"github.com/sphr2k/platform/projects/platform/internal/gitops"
)

func TestVersionFlagUsesBuildMetadata(t *testing.T) {
	oldVersion, oldCommit, oldDate := version, commit, date
	version, commit, date = "1.2.3", "abc1234", "2026-09-30T12:00:00Z"
	t.Cleanup(func() { version, commit, date = oldVersion, oldCommit, oldDate })

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--version"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("version returned code=%d stderr=%s", code, stderr.String())
	}
	for _, want := range []string{"platformctl version 1.2.3", "commit=abc1234", "date=2026-09-30T12:00:00Z"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("version output missing %q: %s", want, stdout.String())
		}
	}
}

func runArgs(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestRootShowsOnlyCurrentCommands(t *testing.T) {
	code, stdout, _ := runArgs(t)
	if code != 0 || !strings.Contains(strings.ToLower(stdout), "usage") {
		t.Fatalf("root exit=%d stdout=%q, want help", code, stdout)
	}
	for _, command := range []string{"homelab", "host", "kubeconfig", "observe"} {
		if !strings.Contains(stdout, command) {
			t.Fatalf("help misses %s: %s", command, stdout)
		}
	}
	for _, retired := range []string{"apply", "plan", "get", "auth", "update", "doctor"} {
		if code, _, _ := runArgs(t, retired); code == 0 {
			t.Fatalf("retired command %s still runs", retired)
		}
	}
	code, stdout, _ = runArgs(t, "observe", "l7", "--help")
	if code != 0 || !strings.Contains(stdout, "NAMESPACE/WORKLOAD") || !strings.Contains(stdout, "--duration") {
		t.Fatalf("observe l7 help exit=%d stdout=%q", code, stdout)
	}
}

func TestRenderSummaryShowsComponentNamespaceAndPhases(t *testing.T) {
	var out bytes.Buffer
	renderer := charmrender.New(&out)
	printRenderSummary(&out, renderer, gitops.RenderResult{Components: []gitops.Component{{
		Scope: "platform", Name: "10-cilium", Namespace: "kube-system",
		Phases: []string{"00-namespace", "20-workload", "40-routing"},
	}}}, true)

	for _, want := range []string{"Applications by wave", "Wave 10", "platform/10-cilium", "kube-system", "ns · workload · routing"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("summary missing %q:\n%s", want, out.String())
		}
	}
}

func TestRenderSummaryHidesPhasesWithoutDetails(t *testing.T) {
	var out bytes.Buffer
	renderer := charmrender.New(&out)
	printRenderSummary(&out, renderer, gitops.RenderResult{Components: []gitops.Component{{
		Scope: "platform", Name: "10-cilium", Phases: []string{"20-workload"},
	}}}, false)
	if strings.Contains(out.String(), "workload") {
		t.Fatalf("compact summary includes phases:\n%s", out.String())
	}
}

func TestSortWavesUsesNumericOrderAndPlacesUnorderedLast(t *testing.T) {
	waves := []string{"100", "—", "20", "05", "10"}

	sortWaves(waves)

	want := []string{"05", "10", "20", "100", "—"}
	if got := strings.Join(waves, ","); got != strings.Join(want, ",") {
		t.Fatalf("sorted waves = %q, want %q", got, strings.Join(want, ","))
	}
}
