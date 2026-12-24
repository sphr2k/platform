package forge

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/sphr2k/forge/internal/forge/githubapp"
)

const (
	testReusableSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testReusableRef = "example/ci/.github/workflows/shared.yml@" + testReusableSHA
	testRunnerRule  = "      runnerEnvironments: [github-hosted]\n"
	testGitHubPath  = "/v1/sts/github/token"
	testGitHubBody  = `{"scope":{"owner":"example","repositories":{"selection":"selected","names":["target"]}},"permissions":{"repository":{"contents":"read"}}}`
)

func actionsGitHubPolicy(event, options string) string {
	return fmt.Sprintf(`apiVersion: forge/v1
cloudflare: {account: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, apiBoundary: {account: [Account Settings Read]}}
issuers:
  - id: actions
    usages: [github-actions]
    issuer: https://token.actions.githubusercontent.com
    audiences: [forge-github, forge-cloudflare-api, forge-oci]
principals:
  - id: automation
    issuer: actions
    actions:
      ownerId: "123"
      repositoryId: "456"
      repository: example/infra
      event: %s
      ref: refs/heads/main
      workflow: deploy.yml
%s    condition: 'true'
grants:
  - principal: automation
    github:
      scope: {owner: example, repositories: {selection: selected, names: [target]}}
      permissions: {repository: {contents: read}}
`, event, options)
}

func privateMainPolicy() string {
	return actionsGitHubPolicy(pushAction, "      mode: private-main\n      reusable: "+testReusableRef+"\n"+testRunnerRule)
}

type actionsGitHubFixture struct {
	h      *STSHandler
	key    *rsa.PrivateKey
	issuer *fakeIssuer
	api    *apiFixture
	logs   bytes.Buffer
}

func newActionsGitHubFixture(t *testing.T, policy string) *actionsGitHubFixture {
	t.Helper()
	a, issuers, err := ParsePolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}
	for _, aud := range issuers[0].Audiences {
		cfg := issuers[0].forAudience(aud)
		a.issuers = append(a.issuers, verifiedIssuer{config: cfg, verifier: oidc.NewVerifier(cfg.Issuer, keys, &oidc.Config{ClientID: aud})})
	}
	f := &actionsGitHubFixture{key: key, issuer: &fakeIssuer{}, api: &apiFixture{}}
	f.h = NewSTSHandler(a, f.issuer, 1, slog.New(slog.NewJSONHandler(&f.logs, nil)))
	f.h.cf = &cloudflareBroker{api: f.api, capacity: make(chan struct{}, 1)}
	return f
}

func (f *actionsGitHubFixture) exchange(t *testing.T, claims map[string]any, path, body string, status int) []byte {
	t.Helper()
	raw := signClaims(t, f.key, claims)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+raw)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, req)
	if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("exchange %s returned %d, want %d", path, w.Code, status)
	}
	if strings.Contains(f.logs.String(), raw) {
		t.Fatal("OIDC token exposed in audit")
	}
	return w.Body.Bytes()
}

func TestPrivateMainActionsPolicy(t *testing.T) {
	policy := privateMainPolicy()
	for _, replacement := range [][2]string{
		{"mode: private-main", "mode: unknown"},
		{"refs/heads/main", "refs/heads/other"},
		{"      reusable: " + testReusableRef + "\n", ""},
		{"@" + testReusableSHA, ""},
		{testReusableSHA, "refs/heads/main"},
		{testReusableSHA, "v1"},
		{testReusableSHA, testReusableSHA[:7]},
		{"event: push", "event: workflow_dispatch\n      commit: " + testReusableSHA},
		{testRunnerRule, "      runnerEnvironments: []\n"},
		{"[github-hosted]", "[other]"},
		{"[github-hosted]", "[github-hosted, self-hosted]"},
	} {
		if _, _, err := ParsePolicy([]byte(strings.Replace(policy, replacement[0], replacement[1], 1))); err == nil {
			t.Errorf("accepted policy with %q replaced by %q", replacement[0], replacement[1])
		}
	}
}

func TestPrivateMainAcceptsOneSelfHostedRunnerClass(t *testing.T) {
	policy := strings.Replace(privateMainPolicy(), "[github-hosted]", "[self-hosted]", 1)
	if _, _, err := ParsePolicy([]byte(policy)); err != nil {
		t.Fatalf("rejected a self-hosted private-main policy: %v", err)
	}
}

func TestRunnerListIsOptional(t *testing.T) {
	for name, policy := range map[string]string{
		"private-main": strings.Replace(privateMainPolicy(), testRunnerRule, "", 1),
		"private-pr":   strings.Replace(privatePRPolicy(), "      runnerEnvironments: [self-hosted]\n", "", 1),
		"schedule":     actionsGitHubPolicy(scheduledEvent, ""),
	} {
		if _, _, err := ParsePolicy([]byte(policy)); err != nil {
			t.Errorf("rejected %s policy without a runner list: %v", name, err)
		}
	}
	f := newActionsGitHubFixture(t, actionsGitHubPolicy(scheduledEvent, ""))
	claims := actionsClaims()
	claims[audClaim], claims["event_name"] = "forge-github", scheduledEvent
	for _, runner := range []string{githubHostedRunner, selfHostedRunner} {
		claims["runner_environment"] = runner
		f.exchange(t, claims, testGitHubPath, testGitHubBody, http.StatusOK)
	}
}

func TestPrivateMainActionsExchange(t *testing.T) {
	f := newActionsGitHubFixture(t, privateMainPolicy())
	claims := actionsClaims()
	claims[audClaim] = "forge-github"
	claims["repository_visibility"] = "private"
	claims["ref_protected"] = "false"
	claims["job_workflow_ref"], claims["job_workflow_sha"] = testReusableRef, testReusableSHA
	for name, wrong := range map[string]any{
		issuerClaim: "https://example.net", audClaim: "forge-oci",
		"repository_owner_id": "789", "repository_id": "999", "repository": "fork/infra",
		"repository_visibility": "internal", "event_name": "pull_request_target", "ref": "refs/tags/main",
		"workflow_ref":     "example/infra/.github/workflows/other.yml@refs/heads/main",
		"job_workflow_ref": claims["workflow_ref"], "job_workflow_sha": strings.Repeat("b", 40),
		"runner_environment": "self-hosted",
	} {
		t.Run(name, func(t *testing.T) {
			status := http.StatusForbidden
			if name == issuerClaim || name == audClaim {
				status = http.StatusUnauthorized
			}
			value := claims[name]
			claims[name] = wrong
			f.exchange(t, claims, testGitHubPath, testGitHubBody, status)
			delete(claims, name)
			f.exchange(t, claims, testGitHubPath, testGitHubBody, status)
			claims[name] = value
		})
	}
	claims["job_workflow_ref"] = strings.Replace(testReusableRef, testReusableSHA, "refs/heads/main", 1)
	f.exchange(t, claims, testGitHubPath, testGitHubBody, http.StatusForbidden)
	claims["job_workflow_ref"] = testReusableRef
	claims[audClaim] = []string{"forge-github", "forge-oci"}
	f.exchange(t, claims, testGitHubPath, testGitHubBody, http.StatusUnauthorized)
	claims[audClaim] = "forge-github"
	f.exchange(t, claims, testGitHubPath, testGitHubBody, http.StatusOK)
	if f.issuer.calls.Load() != 1 {
		t.Fatal("unexpected installation token issuance")
	}
}

// A reviewed caller on a protected branch decides which commit of the reusable workflow runs.
func TestProtectedCallerMayLeaveOutTheReusableCommit(t *testing.T) {
	workflow := strings.TrimSuffix(testReusableRef, "@"+testReusableSHA)
	reusable := "      reusable: " + workflow + "\n"
	pinnedJob := "      commit: " + testReusableSHA + "\n"
	if _, _, err := ParsePolicy([]byte(actionsGitHubPolicy(manualEvent, reusable+pinnedJob))); err == nil {
		t.Error("accepted an unpinned reusable workflow for a pinned manual job")
	}
	f := newActionsGitHubFixture(t, actionsGitHubPolicy(pushAction, reusable))
	other := strings.Repeat("b", 40)
	for _, tc := range []struct {
		ref, sha  any
		protected string
		status    int
	}{
		{testReusableRef, testReusableSHA, "true", http.StatusOK},
		{workflow + "@" + other, other, "true", http.StatusOK},
		{testReusableRef, testReusableSHA, "false", http.StatusForbidden},
		{testReusableRef, other, "true", http.StatusForbidden},
		{workflow + "@refs/heads/main", testReusableSHA, "true", http.StatusForbidden},
		{workflow + "@", "", "true", http.StatusForbidden},
		{strings.Replace(testReusableRef, "shared", "other", 1), testReusableSHA, "true", http.StatusForbidden},
		{nil, nil, "true", http.StatusForbidden},
	} {
		claims := actionsClaims()
		claims[audClaim], claims["event_name"], claims["ref_protected"] = "forge-github", pushAction, tc.protected
		if tc.ref != nil {
			claims["job_workflow_ref"], claims["job_workflow_sha"] = tc.ref, tc.sha
		}
		f.exchange(t, claims, testGitHubPath, testGitHubBody, tc.status)
	}
}

func TestScheduledActionsPolicy(t *testing.T) {
	policy := actionsGitHubPolicy(scheduledEvent, testRunnerRule)
	for _, invalid := range []string{
		actionsGitHubPolicy(scheduledEvent, testRunnerRule+"      commit: "+testReusableSHA+"\n"),
	} {
		if _, _, err := ParsePolicy([]byte(invalid)); err == nil {
			t.Fatal("accepted invalid schedule binding")
		}
	}
	// A schedule takes the same grant kinds as push and dispatch; the reviewed policy decides.
	for _, grant := range []string{
		"    cloudflare:\n      api: {permissions: [Account Settings Read]}\n",
		"    oci: {repositories: [example/target], actions: [pull]}\n",
	} {
		if _, _, err := ParsePolicy([]byte(policy + "  - principal: automation\n" + grant)); err != nil {
			t.Fatalf("rejected scheduled grant: %v", err)
		}
	}
}

func TestScheduledActionsExchange(t *testing.T) {
	f := newActionsGitHubFixture(t, actionsGitHubPolicy(scheduledEvent, testRunnerRule))
	claims := actionsClaims()
	claims[audClaim], claims["event_name"], claims[subjectClaim] = "forge-github", scheduledEvent, "test-subject-marker"
	for _, wantEvent := range []string{pushAction, manualEvent} {
		claims["event_name"] = wantEvent
		f.exchange(t, claims, testGitHubPath, testGitHubBody, http.StatusForbidden)
		legacy := newActionsGitHubFixture(t, actionsGitHubPolicy(wantEvent, ""))
		legacy.exchange(t, claims, testGitHubPath, testGitHubBody, http.StatusOK)
		claims["event_name"] = scheduledEvent
		legacy.exchange(t, claims, testGitHubPath, testGitHubBody, http.StatusForbidden)
	}
	for name, wrong := range map[string]any{
		"ref": "refs/heads/other", "workflow_ref": "example/infra/.github/workflows/other.yml@refs/heads/main",
		"ref_protected": "false", "runner_environment": "self-hosted",
	} {
		value := claims[name]
		claims[name] = wrong
		f.exchange(t, claims, testGitHubPath, testGitHubBody, http.StatusForbidden)
		delete(claims, name)
		f.exchange(t, claims, testGitHubPath, testGitHubBody, http.StatusForbidden)
		claims[name] = value
	}
	for _, body := range []string{
		strings.Replace(testGitHubBody, `"target"`, `"other"`, 1),
		strings.Replace(testGitHubBody, `"example"`, `"other"`, 1),
		strings.Replace(testGitHubBody, `"read"`, `"write"`, 1),
	} {
		f.exchange(t, claims, testGitHubPath, body, http.StatusForbidden)
	}
	const cloudBody = `{"account":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","api":[{"permissions":["Account Settings Read"]}]}`
	f.exchange(t, claims, apiPath, cloudBody, http.StatusUnauthorized)
	claims[audClaim] = "forge-cloudflare-api"
	f.exchange(t, claims, testGitHubPath, testGitHubBody, http.StatusUnauthorized)
	f.exchange(t, claims, apiPath, cloudBody, http.StatusForbidden)
	claims[audClaim] = "forge-github"
	expiry := claims[expiryClaim]
	claims[expiryClaim] = time.Now().Add(-time.Minute).Unix()
	f.exchange(t, claims, testGitHubPath, testGitHubBody, http.StatusUnauthorized)
	claims[expiryClaim] = expiry

	started := time.Now()
	body := f.exchange(t, claims, testGitHubPath, testGitHubBody, http.StatusOK)
	var issued githubapp.IssuedToken
	if err := json.Unmarshal(body, &issued); err != nil {
		t.Fatal(err)
	}
	if issued.Value == "" || issued.ExpiresAt.Before(started.Add(time.Hour)) || issued.ExpiresAt.After(time.Now().Add(time.Hour)) ||
		issued.Scope.Owner != "example" || issued.Scope.Repositories.Selection != "selected" ||
		len(issued.Scope.Repositories.Names) != 1 || issued.Scope.Repositories.Names[0] != "target" ||
		len(issued.Permissions.Repository) != 1 || issued.Permissions.Repository["contents"] != "read" || len(issued.Permissions.Organization) != 0 ||
		f.issuer.calls.Load() != 1 || f.api.calls != 0 {
		t.Fatal("exchange did not issue exactly one token within the requested installation scope")
	}
	audit := f.logs.String()
	if !strings.Contains(audit, `"outcome":"allowed"`) || !strings.Contains(audit, `"principal":"automation"`) ||
		strings.Contains(audit, "test-subject-marker") || strings.Contains(audit, issued.Value) {
		t.Fatal("incorrect or unredacted schedule audit")
	}
}

func TestScheduledPrivateMainExchange(t *testing.T) {
	policy := strings.Replace(privateMainPolicy(), "event: push", "event: schedule", 1)
	f := newActionsGitHubFixture(t, policy)
	c := actionsClaims()
	c[audClaim] = "forge-github"
	c["event_name"] = scheduledEvent
	c["repository_visibility"] = "private"
	c["ref_protected"] = false
	c["job_workflow_ref"] = testReusableRef
	c["job_workflow_sha"] = testReusableSHA
	f.exchange(t, c, testGitHubPath, testGitHubBody, http.StatusOK)
	c["event_name"] = pushAction
	f.exchange(t, c, testGitHubPath, testGitHubBody, http.StatusForbidden)
	c["event_name"] = scheduledEvent
	delete(c, "job_workflow_sha")
	f.exchange(t, c, testGitHubPath, testGitHubBody, http.StatusForbidden)
}
