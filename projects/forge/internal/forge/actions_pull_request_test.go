package forge

import (
	"net/http"
	"strings"
	"testing"
)

func pullRequestPolicy() string {
	return strings.Replace(
		actionsGitHubPolicy(pullRequestEvent, "      reusable: "+testReusableRef+"\n      runnerEnvironments: [self-hosted]\n"),
		`contents: read`, `contents: read, pull_requests: read`, 1)
}

func TestPullRequestPolicy(t *testing.T) {
	policy := pullRequestPolicy()
	if _, _, err := ParsePolicy([]byte(policy)); err != nil {
		t.Fatalf("rejected a valid pull request policy: %v", err)
	}
	for _, replacement := range [][2]string{
		{"refs/heads/main", "refs/heads/other"},
		{"refs/heads/main", "refs/pull/*/merge"},
		{"      reusable: " + testReusableRef + "\n", ""},
		{testReusableRef, testReusable},
		{"      reusable:", "      environment: production\n      reusable:"},
		{"event: pull_request", "event: pull_request_target"},
		{"contents: read", "contents: write"},
	} {
		if _, _, err := ParsePolicy([]byte(strings.Replace(policy, replacement[0], replacement[1], 1))); err == nil {
			t.Errorf("accepted policy with %q replaced by %q", replacement[0], replacement[1])
		}
	}
}

func TestPullRequestGrantsAreReadOnly(t *testing.T) {
	base := strings.Replace(pullRequestPolicy(), "audiences: [forge-github, forge-cloudflare-api, forge-oci]",
		"audiences: [forge-github, forge-cloudflare-api, forge-cloudflare-r2, forge-oci]", 1)
	for grant, valid := range map[string]bool{
		"    cloudflare:\n      api: {permissions: [Workers Scripts Read, DNS Read]}\n":                                  true,
		"    cloudflare:\n      api: {permissions: [Workers Scripts Read, Workers Scripts Write]}\n":                     false,
		"    cloudflare:\n      r2: {buckets: [state], prefix: prd/, actions: [GetObject, HeadObject, ListObjectsV2]}\n": true,
		"    cloudflare:\n      r2: {buckets: [state], prefix: prd/, actions: [GetObject, PutObject]}\n":                 false,
		"    oci: {repositories: [example/target], actions: [pull]}\n":                                                   true,
		"    oci: {repositories: [example/target], actions: [pull, push]}\n":                                             false,
	} {
		policy := base + "  - principal: automation\n" + grant
		_, _, err := ParsePolicy([]byte(policy))
		if valid && err != nil && strings.Contains(err.Error(), "read-only") {
			t.Errorf("rejected read-only grant %q: %v", grant, err)
		}
		if !valid && (err == nil || !strings.Contains(err.Error(), "read-only")) {
			t.Errorf("accepted writing grant %q (err %v)", grant, err)
		}
	}
}

func TestPullRequestExchange(t *testing.T) {
	f := newActionsGitHubFixture(t, pullRequestPolicy())
	claims := actionsClaims()
	claims[audClaim] = "forge-github"
	claims["event_name"] = pullRequestEvent
	claims["ref"] = "refs/pull/12/merge"
	claims["base_ref"] = "main"
	claims["workflow_ref"] = "example/infra/.github/workflows/deploy.yml@refs/pull/12/merge"
	claims["ref_protected"] = "false"
	claims["runner_environment"] = "self-hosted"
	claims["job_workflow_ref"], claims["job_workflow_sha"] = testReusableRef, testReusableSHA
	const body = `{"scope":{"owner":"example","repositories":{"selection":"selected","names":["target"]}},"permissions":{"repository":{"contents":"read"}}}`
	for name, wrong := range map[string]any{
		"ref":                "refs/heads/main",
		"base_ref":           "other",
		"event_name":         "pull_request_target",
		"workflow_ref":       "example/infra/.github/workflows/deploy.yml@refs/pull/13/merge",
		"runner_environment": "github-hosted",
		"job_workflow_sha":   "main",
		"repository":         "fork/infra",
	} {
		t.Run(name, func(t *testing.T) {
			value := claims[name]
			claims[name] = wrong
			f.exchange(t, claims, testGitHubPath, body, http.StatusForbidden)
			delete(claims, name)
			f.exchange(t, claims, testGitHubPath, body, http.StatusForbidden)
			claims[name] = value
		})
	}
	for _, ref := range []string{"refs/pull/0/merge", "refs/pull/12/head", "refs/pull/x/merge"} {
		claims["ref"] = ref
		claims["workflow_ref"] = "example/infra/.github/workflows/deploy.yml@" + ref
		f.exchange(t, claims, testGitHubPath, body, http.StatusForbidden)
	}
	claims["ref"] = "refs/pull/12/merge"
	claims["workflow_ref"] = "example/infra/.github/workflows/deploy.yml@refs/pull/12/merge"
	f.exchange(t, claims, testGitHubPath, body, http.StatusOK)
}
