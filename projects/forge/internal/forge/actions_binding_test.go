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
	testReusable    = "example/ci/.github/workflows/shared.yml"
	testReusableRef = testReusable + "@refs/heads/main"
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

func reusablePolicy() string {
	return actionsGitHubPolicy(pushAction, "      reusable: "+testReusableRef+"\n"+testRunnerRule)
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

func TestReusablePolicy(t *testing.T) {
	policy := reusablePolicy()
	for _, replacement := range [][2]string{
		{testReusableRef, testReusable + "@refs/heads/other"},
		{testReusableRef, testReusable + "@main"},
		{testReusableRef, testReusable + "@v1"},
		{testReusableRef, testReusable + "@" + testReusableSHA[:7]},
		// Older policies must not lose a check silently.
		{testRunnerRule, "      mode: private-main\n"},
		{testRunnerRule, "      commit: " + testReusableSHA + "\n"},
		{testRunnerRule, "      runnerEnvironments: []\n"},
		{"[github-hosted]", "[other]"},
		{"[github-hosted]", "[github-hosted, self-hosted]"},
	} {
		if _, _, err := ParsePolicy([]byte(strings.Replace(policy, replacement[0], replacement[1], 1))); err == nil {
			t.Errorf("accepted policy with %q replaced by %q", replacement[0], replacement[1])
		}
	}
	for _, replacement := range [][2]string{
		{testReusableRef, testReusable},
		{testReusableRef, testReusable + "@" + testReusableSHA},
		{"[github-hosted]", "[self-hosted]"},
	} {
		if _, _, err := ParsePolicy([]byte(strings.Replace(policy, replacement[0], replacement[1], 1))); err != nil {
			t.Errorf("rejected policy with %q replaced by %q: %v", replacement[0], replacement[1], err)
		}
	}
}

func TestRunnerListIsOptional(t *testing.T) {
	for name, policy := range map[string]string{
		"reusable":     strings.Replace(reusablePolicy(), testRunnerRule, "", 1),
		"pull request": strings.Replace(pullRequestPolicy(), "      runnerEnvironments: [self-hosted]\n", "", 1),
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

func TestReusableExchange(t *testing.T) {
	f := newActionsGitHubFixture(t, reusablePolicy())
	claims := actionsClaims()
	claims[audClaim] = "forge-github"
	claims["job_workflow_ref"], claims["job_workflow_sha"] = testReusableRef, testReusableSHA
	for name, wrong := range map[string]any{
		issuerClaim: "https://example.net", audClaim: "forge-oci",
		"repository_owner_id": "789", "repository_id": "999", "repository": "fork/infra",
		"ref_protected": "false", "event_name": "pull_request_target", "ref": "refs/tags/main",
		"workflow_ref":     "example/infra/.github/workflows/other.yml@refs/heads/main",
		"job_workflow_ref": claims["workflow_ref"], "job_workflow_sha": "main",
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
	for _, called := range []string{testReusableSHA, "refs/heads/other"} {
		claims["job_workflow_ref"] = testReusable + "@" + called
		f.exchange(t, claims, testGitHubPath, testGitHubBody, http.StatusForbidden)
	}
	claims["job_workflow_ref"] = testReusableRef
	claims[audClaim] = []string{"forge-github", "forge-oci"}
	f.exchange(t, claims, testGitHubPath, testGitHubBody, http.StatusUnauthorized)
	claims[audClaim] = "forge-github"
	f.exchange(t, claims, testGitHubPath, testGitHubBody, http.StatusOK)
	if f.issuer.calls.Load() != 1 {
		t.Fatal("unexpected installation token issuance")
	}
}

// A reviewed caller on a protected branch decides how it calls the reusable workflow. A policy may still pin a commit.
func TestHowTheReusableWorkflowMayBeCalled(t *testing.T) {
	open := newActionsGitHubFixture(t, actionsGitHubPolicy(pushAction, "      reusable: "+testReusable+"\n"))
	pinned := newActionsGitHubFixture(t, actionsGitHubPolicy(pushAction, "      reusable: "+testReusable+"@"+testReusableSHA+"\n"))
	other := strings.Repeat("b", 40)
	for _, tc := range []struct {
		ref, sha     any
		protected    string
		open, pinned int
	}{
		{testReusableRef, testReusableSHA, "true", http.StatusOK, http.StatusForbidden},
		{testReusable + "@" + testReusableSHA, testReusableSHA, "true", http.StatusOK, http.StatusOK},
		{testReusable + "@" + other, other, "true", http.StatusOK, http.StatusForbidden},
		{testReusableRef, testReusableSHA, "false", http.StatusForbidden, http.StatusForbidden},
		{testReusable + "@" + testReusableSHA, other, "true", http.StatusForbidden, http.StatusForbidden},
		{testReusable + "@refs/heads/other", testReusableSHA, "true", http.StatusForbidden, http.StatusForbidden},
		{testReusable + "@", "", "true", http.StatusForbidden, http.StatusForbidden},
		{strings.Replace(testReusableRef, "shared", "other", 1), testReusableSHA, "true", http.StatusForbidden, http.StatusForbidden},
		{nil, nil, "true", http.StatusForbidden, http.StatusForbidden},
	} {
		claims := actionsClaims()
		claims[audClaim], claims["event_name"], claims["ref_protected"] = "forge-github", pushAction, tc.protected
		if tc.ref != nil {
			claims["job_workflow_ref"], claims["job_workflow_sha"] = tc.ref, tc.sha
		}
		open.exchange(t, claims, testGitHubPath, testGitHubBody, tc.open)
		pinned.exchange(t, claims, testGitHubPath, testGitHubBody, tc.pinned)
	}
}

func TestScheduledActionsPolicy(t *testing.T) {
	policy := actionsGitHubPolicy(scheduledEvent, testRunnerRule)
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
