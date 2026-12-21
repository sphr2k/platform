package bootstrap

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/cluster"
)

// ---- fakes ---------------------------------------------------------------

type fakeCall struct {
	op   string
	args []string
}

type fakeKubectl struct {
	calls       []fakeCall
	existing    map[string]bool // "resource/ns/name" -> exists
	secrets     map[string][]byte
	nodeCount   int
	context     string
	contextErr  error
	applyErr    map[string]error // path substring -> error
	appliedKeys []string
	cssReady    bool
	certsReady  bool
	appHealthy  bool
}

func newFakeKubectl() *fakeKubectl {
	return &fakeKubectl{
		existing:   map[string]bool{},
		secrets:    map[string][]byte{},
		applyErr:   map[string]error{},
		context:    "tcp-test-cluster",
		nodeCount:  0,
		cssReady:   true,
		certsReady: true,
		appHealthy: true,
	}
}

func key(resource, ns, name string) string { return resource + "/" + ns + "/" + name }

func TestDataplaneSeedIncludesCiliumAndDNS(t *testing.T) {
	var cilium, dns bool
	for _, seed := range DataplaneSeed {
		switch seed.Path {
		case "rendered/platform/10-coredns":
			dns = cilium && !seed.Optional
		case "rendered/platform/10-metrics-server":
			t.Fatal("metrics-server belongs to Argo CD")
		}
		if strings.Contains(seed.Path, "10-cilium") {
			cilium = true
		}
	}
	if !cilium || !dns {
		t.Fatal("CoreDNS must follow Cilium as a required seed")
	}
}

func (f *fakeKubectl) ApplyStdin(_ context.Context, manifest []byte) error {
	f.calls = append(f.calls, fakeCall{op: "apply-stdin"})
	// mark secrets as existing after apply, keyed by name found in manifest
	text := string(manifest)
	for _, name := range []string{DopplerTokenSecretName, ArgoRepoSecretName, ArgoRuntimeSecretName} {
		if strings.Contains(text, "name: "+name) {
			ns := DopplerTokenNamespace
			if name != DopplerTokenSecretName {
				ns = "argocd"
			}
			f.existing[key("secret", ns, name)] = true
			if name == DopplerTokenSecretName {
				f.secrets[key("secret", ns, name)+"/token"] = []byte("dp.st.test-token")
			}
		}
	}
	f.appliedKeys = append(f.appliedKeys, text)
	return nil
}

func (f *fakeKubectl) ApplyFile(_ context.Context, path string) error {
	f.calls = append(f.calls, fakeCall{op: "apply-file", args: []string{path}})
	for substr, err := range f.applyErr {
		if strings.Contains(path, substr) {
			return err
		}
	}
	// mark known resources from canonical seed files so downstream phases find them
	base := filepath.Base(path)
	if strings.Contains(path, "00-argocd") && base == "deployments.yaml" {
		f.existing[key("deployment", "argocd", "argocd-server")] = true
	}
	if base == "root-app.yaml" {
		f.existing[key("application", "argocd", "homelab-root")] = true
	}
	if base == "daemonsets.yaml" && strings.Contains(path, "10-cilium") {
		f.existing[key("daemonset", "kube-system", "cilium")] = true
	}
	return nil
}

func (f *fakeKubectl) Exists(_ context.Context, resource, name, namespace string) (bool, error) {
	f.calls = append(f.calls, fakeCall{op: "exists", args: []string{resource, namespace, name}})
	return f.existing[key(resource, namespace, name)], nil
}

func (f *fakeKubectl) CreateNamespace(_ context.Context, name string) error {
	f.calls = append(f.calls, fakeCall{op: "create-ns", args: []string{name}})
	f.existing[key("namespace", "", name)] = true
	return nil
}

func (f *fakeKubectl) WaitCRDEstablished(_ context.Context, name string, _ time.Duration) error {
	f.calls = append(f.calls, fakeCall{op: "wait-crd", args: []string{name}})
	return nil
}

func (f *fakeKubectl) RolloutStatus(_ context.Context, namespace, deployment string, _ time.Duration) error {
	f.calls = append(f.calls, fakeCall{op: "rollout", args: []string{namespace, deployment}})
	return nil
}

func (f *fakeKubectl) CurrentContext(_ context.Context) (string, error) {
	return f.context, f.contextErr
}

func (f *fakeKubectl) NodeCount(_ context.Context) (int, error) {
	return f.nodeCount, nil
}

func (f *fakeKubectl) GetNodeStatus(_ context.Context, name string) (KubeNodeStatus, error) {
	f.calls = append(f.calls, fakeCall{op: "get-node-status", args: []string{name}})
	if f.nodeCount > 0 {
		return KubeNodeStatus{Ready: true, InternalIP: "192.168.200.2", LabelsMatch: true}, nil
	}
	return KubeNodeStatus{}, fmt.Errorf("node not found")
}

func (f *fakeKubectl) IsNotFound(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "not found")
}

func (f *fakeKubectl) IsCiliumReady(_ context.Context, _ string) (bool, error) {
	f.calls = append(f.calls, fakeCall{op: "is-cilium-ready"})
	return f.nodeCount > 0, nil
}

func (f *fakeKubectl) GetPodsToDrain(_ context.Context, _ string) ([]string, error) {
	f.calls = append(f.calls, fakeCall{op: "get-pods-to-drain"})
	if f.nodeCount > 0 {
		return []string{"default/test-pod"}, nil
	}
	return nil, nil
}

func (f *fakeKubectl) GetSecretField(_ context.Context, ns, name, field string) ([]byte, error) {
	f.calls = append(f.calls, fakeCall{op: "get-secret", args: []string{ns, name, field}})
	value, ok := f.secrets[key("secret", ns, name)+"/"+field]
	if !ok {
		return nil, fmt.Errorf("secret field %s/%s.%s not found", ns, name, field)
	}
	return value, nil
}

func (f *fakeKubectl) ClusterSecretStoreReady(context.Context, string) (bool, error) {
	return f.cssReady, nil
}

func (f *fakeKubectl) CertificatesReady(context.Context) (bool, error) {
	return f.certsReady, nil
}

func (f *fakeKubectl) ApplicationHealthy(context.Context, string, string) (bool, error) {
	return f.appHealthy, nil
}

type acceptingValidator struct{}

func (acceptingValidator) Validate(context.Context, string) error { return nil }

type rejectingValidator struct{}

func (rejectingValidator) Validate(context.Context, string) error {
	return fmt.Errorf("invalid token")
}

func (f *fakeKubectl) ops() []string {
	var out []string
	for _, c := range f.calls {
		if c.op == "apply-file" {
			out = append(out, c.op+":"+filepath.Base(c.args[0]))
		} else if c.op == "wait-crd" && len(c.args) > 0 {
			out = append(out, c.op+":"+c.args[0])
		} else {
			out = append(out, c.op)
		}
	}
	return out
}

// fakeRenderer materializes the rendered tree the seed phases expect.
type fakeRenderer struct {
	t          *testing.T
	renderRoot string
	calls      int
	cleaned    bool
	fail       bool
}

func newFakeRenderer(t *testing.T) *fakeRenderer {
	t.Helper()
	return &fakeRenderer{t: t}
}

var fakeRenderFiles = map[string]string{
	"rendered/platform/00-namespaces/namespaces.yaml": `
apiVersion: v1
kind: Namespace
metadata: {name: argocd}
`,
	"rendered/platform/10-cert-manager/customresourcedefinitions.yaml": `
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: certificates.cert-manager.io}
`,
	"rendered/platform/10-external-secrets/customresourcedefinitions.yaml": `
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: externalsecrets.external-secrets.io}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: clustersecretstores.external-secrets.io}
`,
	"rendered/platform/10-external-secrets/clustersecretstores.yaml": `
apiVersion: external-secrets.io/v1
kind: ClusterSecretStore
metadata: {name: doppler}
`,
	"rendered/platform/10-cert-manager/externalsecrets.yaml": `
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: {name: cloudflare-api-token, namespace: cert-manager}
`,
	"rendered/platform/10-coredns/services.yaml": `
apiVersion: v1
kind: Service
metadata: {name: kube-dns, namespace: kube-system}
`,
	"rendered/platform/10-cilium/daemonsets.yaml": `
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: cilium, namespace: kube-system}
`,
	"rendered/platform/10-cilium/issuers.yaml": `
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: {name: hubble-ca, namespace: kube-system}
`,
	"rendered/platform/00-argocd/namespaces.yaml": `
apiVersion: v1
kind: Namespace
metadata: {name: argocd}
`,
	"rendered/platform/00-argocd/customresourcedefinitions.yaml": `
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: applications.argoproj.io}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: applicationsets.argoproj.io}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: appprojects.argoproj.io}
`,
	"rendered/platform/00-argocd/deployments.yaml": `
apiVersion: apps/v1
kind: Deployment
metadata: {name: argocd-server, namespace: argocd}
`,
	"rendered/platform/00-argocd/services.yaml": `
apiVersion: v1
kind: Service
metadata: {name: argocd-server, namespace: argocd}
`,
	"root-app.yaml": `
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: homelab-root, namespace: argocd}
`,
}

func (f *fakeRenderer) RenderBootstrap(_ context.Context, _, _, _, _ string) (RenderResult, error) {
	f.calls++
	if f.fail {
		return RenderResult{}, fmt.Errorf("render boom")
	}
	root, err := os.MkdirTemp("", "fake-render-*")
	if err != nil {
		f.t.Fatal(err)
	}
	f.renderRoot = root
	out := filepath.Join(root, "render")
	for rel, content := range fakeRenderFiles {
		path := filepath.Join(out, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			f.t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			f.t.Fatal(err)
		}
	}
	return RenderResult{OutputDir: out, RootApp: filepath.Join(out, "root-app.yaml")}, nil
}

func (f *fakeRenderer) Cleanup(workspace string) error {
	f.cleaned = true
	return os.RemoveAll(workspace)
}

type testLogger struct{ lines []string }

func (l *testLogger) Printf(format string, args ...any) {
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *testLogger) joined() string { return strings.Join(l.lines, "\n") }

func newTestRunner(kube *fakeKubectl, renderer *fakeRenderer) (*Runner, *testLogger) {
	logger := &testLogger{}
	runner := &Runner{
		Config: &Config{
			Target:            "clastix",
			GitopsRepo:        "https://example.invalid/gitops.git",
			GitopsRevision:    "main",
			KubernetesVersion: "1.34.3",
			ArgocdNamespace:   "argocd",
			Timeout:           time.Minute,
		},
		Kube:   kube,
		Render: renderer,
		Doppler: &FakeDopplerResolver{Secrets: map[string]string{
			ArgoRepoDopplerSecret:    "url: https://example.invalid/gitops.git\ngithubAppID: \"1\"\ngithubAppInstallationID: \"2\"\ngithubAppPrivateKey: KEY\n",
			ArgoRuntimeDopplerSecret: "serverSecretKey: SSK\nadminPasswordHash: HASH\nadminPasswordMtime: MTIME\n",
		}},
		Prompt:      StaticPrompter{Token: "dp.st.test-token"},
		Validator:   acceptingValidator{},
		Interactive: true,
		Log:         logger,
	}
	return runner, logger
}

// ---- runner tests ---------------------------------------------------------

func TestRunExecutesPhasesInCanonicalOrder(t *testing.T) {
	kube := newFakeKubectl()
	renderer := newFakeRenderer(t)
	runner, _ := newTestRunner(kube, renderer)

	// deliberately shuffled
	phases := []cluster.Phase{
		cluster.PhaseRootApp,
		cluster.PhaseSeedDoppler,
		cluster.PhaseVerify,
		cluster.PhaseInstallArgo,
		cluster.PhaseSeedDataplane,
		cluster.PhaseRender,
	}
	if err := runner.Run(context.Background(), phases); err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	ops := kube.ops()
	assertOrder(t, ops,
		"create-ns",                  // seed-doppler (namespace absent)
		"apply-stdin",                // seed-doppler token
		"apply-file:namespaces.yaml", // dataplane: namespaces
	)
	// dataplane before argo before root app
	assertOrder(t, ops,
		"apply-file:daemonsets.yaml", // cilium
		"apply-file:services.yaml",   // CoreDNS
		"apply-file:deployments.yaml",
		"apply-file:root-app.yaml",
	)
	// argo CRDs waited before workload
	assertOrder(t, ops,
		"wait-crd:applications.argoproj.io",
		"apply-file:deployments.yaml",
	)
	firstCilium := indexOfOp(ops, "apply-file:daemonsets.yaml")
	if firstCilium < 0 {
		t.Fatalf("no daemonset applied: %v", ops)
	}
	if !renderer.cleaned {
		t.Fatal("render workspace not cleaned up")
	}
	if _, err := os.Stat(renderer.renderRoot); !os.IsNotExist(err) {
		t.Fatalf("render workspace still exists: %v", err)
	}
}

func TestSeedDopplerSkipsExistingSecret(t *testing.T) {
	kube := newFakeKubectl()
	kube.existing[key("secret", DopplerTokenNamespace, DopplerTokenSecretName)] = true
	kube.secrets[key("secret", DopplerTokenNamespace, DopplerTokenSecretName)+"/token"] = []byte("dp.st.test-token")
	runner, _ := newTestRunner(kube, newFakeRenderer(t))
	runner.Prompt = StaticPrompter{Err: fmt.Errorf("prompt must not be called")}

	if err := runner.Run(context.Background(), []cluster.Phase{cluster.PhaseSeedDoppler}); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	for _, op := range kube.ops() {
		if op == "apply-stdin" || op == "create-ns" {
			t.Fatalf("existing secret must not be re-applied: %v", kube.ops())
		}
	}
}

func TestSeedDopplerInvalidExistingFailsNonInteractive(t *testing.T) {
	kube := newFakeKubectl()
	kube.existing[key("secret", DopplerTokenNamespace, DopplerTokenSecretName)] = true
	kube.secrets[key("secret", DopplerTokenNamespace, DopplerTokenSecretName)+"/token"] = []byte("bad")
	runner, _ := newTestRunner(kube, newFakeRenderer(t))
	runner.Validator = rejectingValidator{}
	runner.Interactive = false
	err := runner.Run(context.Background(), []cluster.Phase{cluster.PhaseSeedDoppler})
	if err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("err = %v", err)
	}
	for _, op := range kube.ops() {
		if op == "apply-stdin" {
			t.Fatal("must not replace token non-interactively")
		}
	}
}

func TestSeedDopplerReplacesInvalidInteractively(t *testing.T) {
	kube := newFakeKubectl()
	kube.existing[key("secret", DopplerTokenNamespace, DopplerTokenSecretName)] = true
	kube.secrets[key("secret", DopplerTokenNamespace, DopplerTokenSecretName)+"/token"] = []byte("bad")
	runner, _ := newTestRunner(kube, newFakeRenderer(t))
	runner.Validator = rejectingValidator{}
	runner.Prompt = StaticPrompter{Token: "dp.st.replacement"}
	// replacement is also rejected by rejectingValidator
	err := runner.Run(context.Background(), []cluster.Phase{cluster.PhaseSeedDoppler})
	if err == nil || !strings.Contains(err.Error(), "replacement") {
		t.Fatalf("err = %v", err)
	}
}

func TestSeedDopplerCreatesNamespaceAndSecret(t *testing.T) {
	kube := newFakeKubectl()
	runner, _ := newTestRunner(kube, newFakeRenderer(t))

	if err := runner.Run(context.Background(), []cluster.Phase{cluster.PhaseSeedDoppler}); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	ops := kube.ops()
	assertOrder(t, ops, "create-ns", "apply-stdin")
	if len(kube.appliedKeys) != 1 || !strings.Contains(kube.appliedKeys[0], "dp.st.test-token") {
		t.Fatalf("secret manifest missing token")
	}
	if !strings.Contains(kube.appliedKeys[0], "namespace: "+DopplerTokenNamespace) {
		t.Fatalf("secret manifest missing namespace: %s", kube.appliedKeys[0])
	}
}

func TestRepeatRunConvergesWithoutRotation(t *testing.T) {
	kube := newFakeKubectl()
	renderer := newFakeRenderer(t)
	runner, _ := newTestRunner(kube, renderer)

	all := cluster.OrderedPhases()
	if err := runner.Run(context.Background(), all); err != nil {
		t.Fatalf("first run: %v", err)
	}
	first := append([]string{}, kube.ops()...)

	kube2calls := newFakeKubectl()
	// cluster state after first run: doppler secret + namespace exist
	kube2calls.existing[key("namespace", "", DopplerTokenNamespace)] = true
	kube2calls.existing[key("secret", DopplerTokenNamespace, DopplerTokenSecretName)] = true
	kube2calls.secrets[key("secret", DopplerTokenNamespace, DopplerTokenSecretName)+"/token"] = []byte("dp.st.test-token")
	kube2calls.existing[key("deployment", "argocd", "argocd-server")] = true
	kube2calls.existing[key("application", "argocd", "homelab-root")] = true
	renderer2 := newFakeRenderer(t)
	runner2, _ := newTestRunner(kube2calls, renderer2)
	if err := runner2.Run(context.Background(), all); err != nil {
		t.Fatalf("second run: %v", err)
	}
	second := kube2calls.ops()

	// second run must not re-apply the doppler token (no rotation)
	countApplyStdin := 0
	for _, op := range second {
		if op == "apply-stdin" {
			countApplyStdin++
		}
	}
	// argo secrets still applied declaratively (2), doppler token skipped (0)
	if countApplyStdin != 2 {
		t.Fatalf("second run apply-stdin count = %d, want 2 (argo repo+runtime only)", countApplyStdin)
	}
	// same apply-file sequence in both runs
	var firstApplies, secondApplies []string
	for _, op := range first {
		if strings.HasPrefix(op, "apply-file:") {
			firstApplies = append(firstApplies, op)
		}
	}
	for _, op := range second {
		if strings.HasPrefix(op, "apply-file:") {
			secondApplies = append(secondApplies, op)
		}
	}
	if strings.Join(firstApplies, ",") != strings.Join(secondApplies, ",") {
		t.Fatalf("apply sequences diverge:\nfirst:  %v\nsecond: %v", firstApplies, secondApplies)
	}
}

func TestRecoveryRangeRendersImplicitly(t *testing.T) {
	kube := newFakeKubectl()
	kube.existing[key("deployment", "argocd", "argocd-server")] = true
	kube.existing[key("application", "argocd", "homelab-root")] = true
	renderer := newFakeRenderer(t)
	runner, _ := newTestRunner(kube, renderer)

	// recovery: only install-argo .. verify
	rangeStart := indexOfPhase(cluster.PhaseInstallArgo)
	rangeEnd := indexOfPhase(cluster.PhaseVerify)
	phases := cluster.OrderedPhases()[rangeStart : rangeEnd+1]

	if err := runner.Run(context.Background(), phases); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if renderer.calls != 1 {
		t.Fatalf("implicit render calls = %d, want 1", renderer.calls)
	}
	ops := kube.ops()
	for _, op := range ops {
		if op == "create-ns" {
			t.Fatalf("seed-doppler must not run in recovery range: %v", ops)
		}
	}
	assertOrder(t, ops, "apply-file:namespaces.yaml", "apply-file:root-app.yaml")
}

func TestVerifySkipsRolloutWithoutNodes(t *testing.T) {
	kube := newFakeKubectl()
	kube.existing[key("deployment", "argocd", "argocd-server")] = true
	kube.existing[key("application", "argocd", "homelab-root")] = true
	kube.nodeCount = 0
	runner, logger := newTestRunner(kube, newFakeRenderer(t))

	if err := runner.Run(context.Background(), []cluster.Phase{cluster.PhaseVerify}); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	for _, op := range kube.ops() {
		if op == "rollout" {
			t.Fatalf("rollout must be skipped without nodes: %v", kube.ops())
		}
	}
	if !strings.Contains(logger.joined(), "no worker nodes") {
		t.Fatalf("missing skip log: %v", logger.lines)
	}
}

func TestVerifyWaitsForRolloutWithNodes(t *testing.T) {
	kube := newFakeKubectl()
	kube.existing[key("deployment", "argocd", "argocd-server")] = true
	kube.existing[key("application", "argocd", "homelab-root")] = true
	kube.nodeCount = 2
	runner, _ := newTestRunner(kube, newFakeRenderer(t))

	if err := runner.Run(context.Background(), []cluster.Phase{cluster.PhaseVerify}); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	found := false
	for _, c := range kube.calls {
		if c.op == "rollout" && c.args[0] == "argocd" && c.args[1] == "argocd-server" {
			found = true
		}
	}
	if !found {
		t.Fatalf("rollout status not called: %v", kube.ops())
	}
}

func TestVerifyFailsWithoutArgoServer(t *testing.T) {
	kube := newFakeKubectl()
	runner, _ := newTestRunner(kube, newFakeRenderer(t))
	err := runner.Run(context.Background(), []cluster.Phase{cluster.PhaseVerify})
	if err == nil || !strings.Contains(err.Error(), "argocd-server") {
		t.Fatalf("Run() error = %v", err)
	}
}

func TestArgoSecretsContainExpectedKeysAndNoLeak(t *testing.T) {
	kube := newFakeKubectl()
	doppler := &FakeDopplerResolver{Secrets: map[string]string{
		ArgoRepoDopplerSecret:    "url: https://example.invalid/gitops.git\ngithubAppID: \"1\"\ngithubAppInstallationID: \"2\"\ngithubAppPrivateKey: SUPERSECRETKEY\n",
		ArgoRuntimeDopplerSecret: "serverSecretKey: TOPSECRETSsk\nadminPasswordHash: HASH\nadminPasswordMtime: MTIME\n",
	}}
	logger := &testLogger{}
	err := SeedArgoSecrets(context.Background(), kube, doppler, "argocd", logger)
	if err != nil {
		t.Fatalf("SeedArgoSecrets() error = %v", err)
	}
	if len(kube.appliedKeys) != 2 {
		t.Fatalf("applied %d secrets, want 2", len(kube.appliedKeys))
	}
	joined := strings.Join(kube.appliedKeys, "\n")
	for _, want := range []string{
		"argocd.argoproj.io/secret-type: repository",
		"name: homelab-gitops",
		"name: argocd-secret",
		"server.secretkey",
		"admin.password",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("argo secret manifests missing %q:\n%s", want, joined)
		}
	}
	// logs must not contain secret values
	if strings.Contains(logger.joined(), "SUPERSECRETKEY") || strings.Contains(logger.joined(), "TOPSECRETSsk") {
		t.Fatalf("secret value leaked into logs: %s", logger.joined())
	}
}

func TestArgoSecretsMissingFieldFails(t *testing.T) {
	kube := newFakeKubectl()
	doppler := &FakeDopplerResolver{Secrets: map[string]string{
		ArgoRepoDopplerSecret: "url: https://example.invalid/gitops.git\n",
	}}
	err := SeedArgoSecrets(context.Background(), kube, doppler, "argocd", &testLogger{})
	if err == nil {
		t.Fatal("expected error for missing field")
	}
	// iteration order of missing-field map is non-deterministic; just check
	// that some field from the required set is reported
	want := []string{"githubAppID", "githubAppInstallationID", "githubAppPrivateKey"}
	found := false
	for _, f := range want {
		if strings.Contains(err.Error(), f) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("error = %v, want one of %v", err, want)
	}
}

func TestDataplaneSeedFailureStopsBeforeArgo(t *testing.T) {
	kube := newFakeKubectl()
	kube.applyErr["10-cilium"] = fmt.Errorf("cilium apply boom")
	runner, _ := newTestRunner(kube, newFakeRenderer(t))

	err := runner.Run(context.Background(), cluster.OrderedPhases())
	if err == nil || !strings.Contains(err.Error(), "seed-dataplane") {
		t.Fatalf("Run() error = %v", err)
	}
	for _, op := range kube.ops() {
		if op == "apply-file:deployments.yaml" || op == "apply-file:root-app.yaml" {
			t.Fatalf("argo applied despite dataplane failure: %v", kube.ops())
		}
	}
}

// ---- helpers --------------------------------------------------------------

func indexOfOp(ops []string, want string) int {
	for i, op := range ops {
		if op == want {
			return i
		}
	}
	return -1
}

func indexOfPhase(phase cluster.Phase) int {
	for i, p := range cluster.OrderedPhases() {
		if p == phase {
			return i
		}
	}
	return -1
}

func assertOrder(t *testing.T, ops []string, sequence ...string) {
	t.Helper()
	prev := -1
	for _, want := range sequence {
		idx := -1
		for i := prev + 1; i < len(ops); i++ {
			if ops[i] == want {
				idx = i
				break
			}
		}
		if idx < 0 {
			t.Fatalf("op %q not found after index %d in %v", want, prev, ops)
		}
		prev = idx
	}
}
