package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	charmoutput "github.com/sphr2k/charmcli/output"
	charmrender "github.com/sphr2k/charmcli/render"
	"github.com/sphr2k/platform/projects/homelabctl/internal/app"
	"github.com/sphr2k/platform/projects/homelabctl/internal/bootstrap"
	"github.com/sphr2k/platform/projects/homelabctl/internal/cli"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/gitops"
	"github.com/sphr2k/platform/projects/homelabctl/internal/status"
	"github.com/zalando/go-keyring"
)

func TestRenderApplyNodeShowsChangesAsReadableList(t *testing.T) {
	var output bytes.Buffer
	err := renderApplyNode(&output, charmoutput.Human, applyNodeOutput{
		Name: "homelab-node-3", Action: "create", DryRun: true,
		Fields: []string{"VCN homelab-oci-worker", "Compute Instance homelab-node-3 (VM.Standard.A1.Flex, 2 OCPU, 12 GiB RAM)"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := output.String()
	for _, want := range []string{"Changes", "- VCN homelab-oci-worker", "VM.Standard.A1.Flex, 2 OCPU, 12 GiB RAM"} {
		if !strings.Contains(got, want) {
			t.Fatalf("renderApplyNode() = %q, missing %q", got, want)
		}
	}
	if strings.Contains(got, "Fields") {
		t.Fatalf("renderApplyNode() retained Fields label: %q", got)
	}
}

func TestAuthKubernetesEmitsOnlyExecCredentialJSON(t *testing.T) {
	keyring.MockInit()
	cacheRoot := t.TempDir()
	t.Setenv("HOME", cacheRoot)
	var base string
	var refreshRequests atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/resource", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+base+`/metadata"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/metadata", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"resource": base + "/resource", "authorization_servers": []string{base}})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
			"registration_endpoint": base + "/register", "code_challenge_methods_supported": []string{"S256"},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse token request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if got := r.Form.Get("grant_type"); got != "refresh_token" {
			t.Errorf("grant_type = %q, want refresh_token", got)
		}
		if got := r.Form.Get("refresh_token"); got != "test-refresh-token" {
			t.Errorf("refresh_token = %q, want preloaded keyring credential", got)
		}
		refreshRequests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "test-access-token", "token_type": "Bearer", "expires_in": 300,
			"refresh_token": "rotated-refresh-token",
		})
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	base = server.URL
	resource := base + "/resource"
	clientID := "test-client"
	cacheBase, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(cacheBase, "homelabctl", "kubernetes-auth")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	resourceHash := sha256.Sum256([]byte(resource))
	cacheData, err := json.Marshal(map[string]any{"version": 2, "resource": resource, "issuer": base, "client_id": clientID})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, hex.EncodeToString(resourceHash[:12])+".json"), cacheData, 0o600); err != nil {
		t.Fatal(err)
	}
	keyHash := sha256.Sum256([]byte(base + "\x00" + resource + "\x00" + clientID))
	key := "kubernetes-oauth-" + hex.EncodeToString(keyHash[:])
	if err := keyring.Set("homelabctl", key, "test-refresh-token"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBERNETES_EXEC_INFO", `{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","spec":{"interactive":true,"cluster":{"server":"`+resource+`"}}}`)

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"auth", "kubernetes"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%q", code, stderr.String())
	}
	var response map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &response); err != nil {
		t.Fatalf("stdout is not exactly one JSON document: %v; stdout=%q", err, stdout.String())
	}
	if response["apiVersion"] != "client.authentication.k8s.io/v1" || response["kind"] != "ExecCredential" {
		t.Fatalf("unexpected ExecCredential envelope: %#v", response)
	}
	status, ok := response["status"].(map[string]any)
	if !ok || status["token"] != "test-access-token" {
		t.Fatalf("unexpected ExecCredential status: %#v", response["status"])
	}
	expiry, ok := status["expirationTimestamp"].(string)
	if !ok {
		t.Fatalf("ExecCredential expiration timestamp has type %T", status["expirationTimestamp"])
	}
	if _, err := time.Parse(time.RFC3339, expiry); err != nil {
		t.Fatalf("invalid ExecCredential expiration timestamp: %q", expiry)
	}
	if got := refreshRequests.Load(); got != 1 {
		t.Fatalf("refresh requests = %d, want 1", got)
	}
	if got, err := keyring.Get("homelabctl", key); err != nil || got != "rotated-refresh-token" {
		t.Fatalf("rotated refresh token not persisted in keyring: got=%q err=%v", got, err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr output: %q", stderr.String())
	}
}

func TestVersionFlagUsesBuildMetadata(t *testing.T) {
	oldVersion, oldCommit, oldDate := version, commit, date
	version, commit, date = "1.2.3", "abc1234", "2026-09-30T12:00:00Z"
	t.Cleanup(func() { version, commit, date = oldVersion, oldCommit, oldDate })

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--version"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("version returned code=%d stderr=%s", code, stderr.String())
	}
	for _, want := range []string{"homelabctl version 1.2.3", "commit=abc1234", "date=2026-09-30T12:00:00Z"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("version output missing %q: %s", want, stdout.String())
		}
	}
}

const testPlatform = `
targets:
  test-target:
    kubernetesVersion: 1.34.3
    clusterNetwork:
      pods: 10.244.0.0/16
      services: 10.96.0.0/16
    controlPlane:
      apiFQDN: test.k8s.example.com
      konnectivityFQDN: test.konnectivity.example.com
    externalDNS:
      domainFilters:
        - example.com
      txtOwnerId: test
    gitops:
      repository: https://github.com/sphr2k/homelab-gitops.git
      revision: main
    ingress:
      publicIPv4: 192.0.2.1
nodes:
  local:
    - name: pet-node
      provider: esxi
      lifecycle: pet
      auth:
        username: ubuntu
        sshPublicKey: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTestsOnly pet
      network:
        interface: ens192
        ipv4:
          address: 10.0.7.20
          gateway: 10.0.7.1
          prefixLength: 24
      resources:
        cpu: 4
        memoryMiB: 8192
      storage:
        datastore: SSD
        diskGiB: 80
      placement:
        esxiHost: 10.0.7.200
        portgroup: VM Network
      image:
        url: https://example.invalid/image.ova
  cloud:
    - name: cattle-node
      provider: hcloud
      lifecycle: cattle
      auth:
        username: ubuntu
        sshPublicKey: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTestsOnly cattle
      placement:
        location: fsn1
        serverType: cx33
        firewall: cattle-node
      image:
        name: ubuntu-24.04
`

func writePlatform(t *testing.T) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "platform.yaml")
	if err := os.WriteFile(path, []byte(testPlatform), 0o600); err != nil {
		t.Fatal(err)
	}
	kluctl := `
discriminator: "homelab-test"

targets:
  - name: test-target
    context: tcp-test-cluster
    args:
      targetConfig:
        controlPlaneProvider: clastix
        networkOwner: repository
        publicIngressMode: cilium-lb-ipam
        dnsScope: production
        rehearsal: false
        placement:
          label: homelab.sphr2k.io/location
          cloud: cloud
          local: local
args:
  - name: targetConfig
`
	if err := os.WriteFile(filepath.Join(dir, ".kluctl.yaml"), []byte(kluctl), 0o600); err != nil {
		t.Fatal(err)
	}
	kubeconfig := filepath.Join(dir, "kubeconfig.yaml")
	kubeconfigContent := `
apiVersion: v1
kind: Config
current-context: tcp-test-cluster
contexts:
- name: tcp-test-cluster
  context:
    cluster: test-cluster
    user: test-user
clusters:
- name: test-cluster
  cluster:
    server: https://test.example.com
users:
- name: test-user
  user:
    token: test-token
`
	if err := os.WriteFile(kubeconfig, []byte(kubeconfigContent), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, dir, kubeconfig
}

func runArgs(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestRootAndVerbGroupsRenderHelpWithoutExecuting(t *testing.T) {
	code, stdout, _ := runArgs(t)
	if code != 0 {
		t.Fatalf("root exit=%d, want 0", code)
	}
	if !strings.Contains(strings.ToLower(stdout), "usage") {
		t.Fatalf("root stdout=%q, want Fang help", stdout)
	}

	code, stdout, _ = runArgs(t, "get")
	if code != 0 {
		t.Fatalf("get exit=%d, want 0", code)
	}
	if !strings.Contains(strings.ToLower(stdout), "usage") {
		t.Fatalf("get stdout=%q, want Fang help", stdout)
	}

	code, stdout, _ = runArgs(t, "observe", "l7", "--help")
	if code != 0 || !strings.Contains(stdout, "NAMESPACE/WORKLOAD") || !strings.Contains(stdout, "--duration") {
		t.Fatalf("observe l7 help exit=%d stdout=%q", code, stdout)
	}

	code, stdout, _ = runArgs(t, "gitops", "--repo-root", t.TempDir())
	if code != 0 || !strings.Contains(stdout, "GitOps status") || strings.Contains(strings.ToLower(stdout), "usage") {
		t.Fatalf("gitops status exit=%d stdout=%q", code, stdout)
	}

	code, stdout, _ = runArgs(t, "update")
	if code != 0 || !strings.Contains(stdout, "Update status") || strings.Contains(strings.ToLower(stdout), "usage") {
		t.Fatalf("update status exit=%d stdout=%q", code, stdout)
	}

	for _, test := range []struct {
		command    []string
		expectsYes bool
	}{
		{command: []string{"gitops", "plan", "--help"}},
		{command: []string{"gitops", "apply", "--help"}, expectsYes: true},
		{command: []string{"update", "apps", "apply", "--help"}, expectsYes: true},
	} {
		code, stdout, _ = runArgs(t, test.command...)
		if code != 0 || !strings.Contains(strings.ToLower(stdout), "usage") || (test.expectsYes && !strings.Contains(stdout, "--yes")) {
			t.Fatalf("%s help exit=%d stdout=%q", strings.Join(test.command, " "), code, stdout)
		}
	}
}

func TestGitOpsApplyIsTheOnlyMutatingCommand(t *testing.T) {
	command := newGitOpsCommand(&commandState{})
	apply, _, err := command.Find([]string{"apply"})
	if err != nil {
		t.Fatal(err)
	}
	if apply.Use != "apply" {
		t.Fatalf("canonical gitops command = %q, want apply", apply.Use)
	}
	for _, alias := range apply.Aliases {
		if alias == "publish" {
			t.Fatalf("gitops apply aliases = %v, must not include publish", apply.Aliases)
		}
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

func TestApplyNodePetReachesExistingHostComposition(t *testing.T) {
	platform, repoRoot, kubeconfig := writePlatform(t)
	orig := compose
	composed := false
	compose = func(
		_ context.Context, opts cli.Options, declared config.Node, _ *bootstrap.Config, _ io.Writer,
	) (*app.Runtime, error) {
		composed = true
		if declared.Lifecycle != config.LifecyclePet || !opts.Enroll {
			t.Fatal("missing explicit PET enrollment")
		}
		return nil, errorsForTest("existing-host composition reached")
	}
	t.Cleanup(func() { compose = orig })
	_, _, stderr := runArgs(t, "apply", "node", "pet-node", "--enroll", "--yes",
		"--platform-file", platform, "--repo-root", repoRoot, "--kubeconfig", kubeconfig)
	if !composed || !strings.Contains(strings.ToLower(stderr), "existing-host composition reached") {
		t.Fatalf("composition: %s", stderr)
	}
}

func TestCanonicalNodeAndClusterCommandsRouteToComposition(t *testing.T) {
	platform, repoRoot, kubeconfig := writePlatform(t)
	orig := compose
	var gotNode string
	compose = func(
		_ context.Context, opts cli.Options, declared config.Node, _ *bootstrap.Config, _ io.Writer,
	) (*app.Runtime, error) {
		gotNode = declared.Name
		return nil, fmt.Errorf("composed kind=%d node=%s", opts.Kind, declared.Name)
	}
	t.Cleanup(func() { compose = orig })

	code, _, stderr := runArgs(t, "apply", "node", "cattle-node", "--yes", "--platform-file", platform, "--repo-root", repoRoot, "--kubeconfig", kubeconfig)
	if code != 2 || gotNode != "cattle-node" || !strings.Contains(strings.ToLower(stderr), "composed") {
		t.Fatalf("apply node: exit=%d node=%q stderr=%q", code, gotNode, stderr)
	}

	gotNode = ""
	code, _, stderr = runArgs(t, "describe", "node", "ghost-node", "--platform-file", platform, "--repo-root", repoRoot, "--kubeconfig", kubeconfig)
	if code != 2 || !strings.Contains(stderr, "not found") {
		t.Fatalf("describe ghost: exit=%d stderr=%q", code, stderr)
	}
}

func TestApplyClusterUsesAmbientKubeconfig(t *testing.T) {
	platform, repoRoot, kubeconfig := writePlatform(t)
	t.Setenv("KUBECONFIG", kubeconfig)
	orig := compose
	composed := false
	compose = func(_ context.Context, opts cli.Options, _ config.Node, _ *bootstrap.Config, _ io.Writer) (*app.Runtime, error) {
		composed = true
		if opts.Kubeconfig != "" {
			t.Fatalf("omitted --kubeconfig should stay ambient, got %q", opts.Kubeconfig)
		}
		return nil, fmt.Errorf("composed bootstrap")
	}
	t.Cleanup(func() { compose = orig })

	code, _, stderr := runArgs(t, "apply", "cluster", "--from-phase", "render", "--platform-file", platform, "--repo-root", repoRoot)
	if code != 2 || !composed || !strings.Contains(strings.ToLower(stderr), "composed bootstrap") {
		t.Fatalf("exit=%d composed=%t stderr=%q", code, composed, stderr)
	}
}

func errorsForTest(message string) error { return fmt.Errorf("%s", message) }

func TestNodeSummaryUsesCiliumAsOnlyDataplaneHealth(t *testing.T) {
	ok := status.Layer{State: status.StateOK}
	report := &status.Report{
		Provider: ok, SSH: ok, Host: ok, Kubernetes: ok, Labels: ok, Workloads: ok, Cilium: ok,
	}
	value := summarizeNode(config.Node{Name: "node-1"}, report)
	if value.Health != "Healthy" || value.Cilium != status.StateOK {
		t.Fatalf("summary = %+v", value)
	}

	var output bytes.Buffer
	if err := renderNodeSummaries(&output, []nodeSummary{value}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "CILIUM") {
		t.Fatalf("node summary should expose only Cilium dataplane health:\n%s", output.String())
	}
	if doctor := buildDoctorResult([]*status.Report{report}); doctor.Errors != 0 {
		t.Fatalf("doctor = %+v", doctor)
	}
}
