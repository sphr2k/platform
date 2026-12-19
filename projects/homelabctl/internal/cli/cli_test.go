package cli

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sphr2k/platform/projects/homelabctl/internal/cluster"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

func mustParse(t *testing.T, args ...string) Options {
	t.Helper()
	opts, err := Parse(args)
	if err != nil {
		t.Fatalf("Parse(%v) error = %v", args, err)
	}
	return opts
}

func mustFail(t *testing.T, wantSubstr string, args ...string) {
	t.Helper()
	_, err := Parse(args)
	if err == nil {
		t.Fatalf("Parse(%v) succeeded, want error containing %q", args, wantSubstr)
	}
	var usage *UsageError
	if !errors.As(err, &usage) {
		t.Fatalf("Parse(%v) error type = %T, want UsageError (%v)", args, err, err)
	}
	if !strings.Contains(err.Error(), wantSubstr) {
		t.Fatalf("Parse(%v) error = %q, want substring %q", args, err.Error(), wantSubstr)
	}
}

func TestParseAcceptsExactlyTheSupportedSurface(t *testing.T) {
	bootstrap := mustParse(t, "cluster", "bootstrap")
	if bootstrap.Kind != KindClusterBootstrap {
		t.Fatalf("kind = %v", bootstrap.Kind)
	}
	if len(bootstrap.Phases) != len(cluster.OrderedPhases()) {
		t.Fatalf("default phases = %v, want full range", bootstrap.Phases)
	}

	create := mustParse(t, "node", "create", "homelab-node-2")
	if create.Kind != KindNodeCreate || create.NodeName != "homelab-node-2" {
		t.Fatalf("create = %#v", create)
	}
	if create.RequireConfirmation {
		t.Fatal("create must not require confirmation")
	}

	apply := mustParse(t, "node", "apply", "homelab-node-2")
	if apply.Kind != KindNodeApply || apply.NodeName != "homelab-node-2" || !apply.RequireConfirmation {
		t.Fatalf("apply = %#v", apply)
	}

	status := mustParse(t, "node", "status", "homelab-node-1")
	if status.Kind != KindNodeStatus || status.NodeName != "homelab-node-1" {
		t.Fatalf("status = %#v", status)
	}
	if status.Output != OutputHuman {
		t.Fatalf("default output = %q", status.Output)
	}
}

func TestParseRejectsRetiredOperations(t *testing.T) {
	for _, op := range []string{"replace", "plan", "deploy", "adopt", "verify"} {
		mustFail(t, "retired", "node", op, "homelab-node-2")
	}
}

func TestParseNodeWithOnlyJustFlagsShowsUsage(t *testing.T) {
	mustFail(t, "missing node operation", "node", "--platform-file", "platform.yaml", "--repo-root", ".")
	mustParse(t, "node", "apply", "homelab-node-2", "--platform-file", "platform.yaml", "--repo-root", ".")
}

func TestParseRejectsUnknownCommands(t *testing.T) {
	mustFail(t, "usage") // no args
	mustFail(t, "unsupported command", "destroy", "everything")
	mustFail(t, "unsupported node operation", "node", "drain", "homelab-node-2")
	mustFail(t, "only \"cluster bootstrap\"", "cluster", "teardown")
	mustFail(t, "only \"cluster bootstrap\"", "cluster")
}

func TestParseRejectsJoinFileAndLegacyFlags(t *testing.T) {
	// flag package errors surface as plain errors, not UsageError, so assert directly
	for _, args := range [][]string{
		{"node", "create", "homelab-node-2", "--join-file", "/tmp/join.yaml"},
		{"node", "replace", "homelab-node-2", "--join-file", "/tmp/join.yaml"},
		{"node", "create", "--node", "homelab-node-2"},
	} {
		if _, err := Parse(args); err == nil {
			t.Fatalf("Parse(%v) succeeded, want rejection", args)
		}
	}
}

func TestParseNodeRequiresExactlyOneName(t *testing.T) {
	mustFail(t, "exactly one node name", "node", "create")
	mustFail(t, "at most one node name", "node", "status", "a", "b")
	mustFail(t, "exactly one node name", "node", "apply")
}

func TestParseStatusAllowsAllNodes(t *testing.T) {
	all := mustParse(t, "node", "status")
	if all.Kind != KindNodeStatus || all.NodeName != "" {
		t.Fatalf("all-node status = %#v", all)
	}
	named := mustParse(t, "node", "status", "homelab-node-1")
	if named.NodeName != "homelab-node-1" {
		t.Fatalf("named status = %#v", named)
	}
}

func TestApplyConfirmationGuard(t *testing.T) {
	apply := mustParse(t, "node", "apply", "homelab-node-2")
	if !apply.RequireConfirmation {
		t.Fatal("apply without --yes must require confirmation")
	}
	confirmed := mustParse(t, "node", "apply", "homelab-node-2", "--yes")
	if confirmed.RequireConfirmation {
		t.Fatal("apply --yes must skip confirmation")
	}
	// --yes must not leak onto non-destructive commands
	if _, err := Parse([]string{"node", "status", "homelab-node-1", "--yes"}); err == nil {
		t.Fatal("status accepted --yes; status must stay strictly read-only")
	}
	if _, err := Parse([]string{"node", "create", "homelab-node-2", "--yes"}); err == nil {
		t.Fatal("create accepted --yes; only apply may skip confirmation")
	}
}

func TestStatusOutputValidation(t *testing.T) {
	jsonOut := mustParse(t, "node", "status", "homelab-node-1", "--output", "json")
	if jsonOut.Output != OutputJSON {
		t.Fatalf("output = %q", jsonOut.Output)
	}
	mustFail(t, "--output", "node", "status", "homelab-node-1", "--output", "yaml")
}

func TestBootstrapPhaseRange(t *testing.T) {
	partial := mustParse(t, "cluster", "bootstrap", "--from-phase", "install-argo", "--to-phase", "verify")
	if len(partial.Phases) != 3 || partial.Phases[0] != cluster.PhaseInstallArgo || partial.Phases[2] != cluster.PhaseVerify {
		t.Fatalf("phases = %v", partial.Phases)
	}

	open := mustParse(t, "cluster", "bootstrap", "--from-phase", "root-app")
	if len(open.Phases) != 2 || open.Phases[0] != cluster.PhaseRootApp {
		t.Fatalf("open-ended phases = %v", open.Phases)
	}

	mustFail(t, "unknown phase", "cluster", "bootstrap", "--from-phase", "seed-dopplerx")
	mustFail(t, "runs after", "cluster", "bootstrap", "--from-phase", "verify", "--to-phase", "render")
}

func TestCommonFlagDefaultsAndValidation(t *testing.T) {
	opts := mustParse(t, "node", "status", "n1")
	if opts.PlatformFile != "platform.yaml" || opts.RepoRoot != "." || opts.Timeout != 10*time.Minute {
		t.Fatalf("defaults = %#v", opts)
	}
	mustFail(t, "--timeout must be positive", "node", "status", "n1", "--timeout", "0s")
}

func TestParseAllowsFlagsAroundPositionalName(t *testing.T) {
	after := mustParse(t, "node", "apply", "homelab-node-2", "--yes")
	before := mustParse(t, "node", "apply", "--yes", "homelab-node-2")
	eqForm := mustParse(t, "node", "apply", "homelab-node-2", "--yes=true", "--timeout=30s")
	for i, opts := range []Options{after, before, eqForm} {
		if opts.NodeName != "homelab-node-2" || opts.RequireConfirmation {
			t.Fatalf("variant %d = %#v", i, opts)
		}
	}
	if eqForm.Timeout != 30*time.Second {
		t.Fatalf("eq-form timeout = %v", eqForm.Timeout)
	}
	spaced := mustParse(t, "node", "status", "homelab-node-1", "--output", "json", "--kubeconfig", "/tmp/kc")
	if spaced.Output != OutputJSON || spaced.Kubeconfig != "/tmp/kc" {
		t.Fatalf("spaced flags = %#v", spaced)
	}
}

func TestValidateNodeGuard(t *testing.T) {
	pet := config.Node{Name: "homelab-node-1", Lifecycle: config.LifecyclePet}
	cattle := config.Node{Name: "homelab-node-2", Lifecycle: config.LifecycleCattle}
	disposable := config.Node{Name: "test-node", Lifecycle: config.LifecycleDisposable}

	cases := []struct {
		name    string
		kind    Kind
		node    config.Node
		wantErr string
	}{
		{"create rejects pet", KindNodeCreate, pet, "pet"},
		{"create allows cattle", KindNodeCreate, cattle, ""},
		{"create allows disposable", KindNodeCreate, disposable, ""},
		{"apply allows existing pet host", KindNodeApply, pet, ""},
		{"apply allows cattle", KindNodeApply, cattle, ""},
		{"status allows pet read-only", KindNodeStatus, pet, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{Kind: tc.kind}
			err := opts.ValidateNodeGuard(tc.node)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("ValidateNodeGuard() error = %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("ValidateNodeGuard() error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestExitCodeConvention(t *testing.T) {
	if got := ExitCode(&UsageError{Message: "x"}); got != 2 {
		t.Fatalf("usage exit code = %d, want 2", got)
	}
	if got := ExitCode(errors.New("boom")); got != 1 {
		t.Fatalf("runtime exit code = %d, want 1", got)
	}
}
