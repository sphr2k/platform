package forge

import (
	"context"
	"testing"
)

const groupPolicy = `apiVersion: forge/v1
issuers:
  - {id: buildkite-oci, issuer: https://agent.buildkite.com, audiences: [oci-gateway], usages: [oci]}
  - {id: cloudflare-oci, issuer: https://issuer.example.invalid, audiences: [example-oci], usages: [oci]}
principals:
  - id: buildkite-poc-pull-push
    issuer: buildkite-oci
    condition: "claims.iss == 'https://agent.buildkite.com' && claims.organization_slug == 'sphr2k' && claims.build_branch == 'main' && claims.pipeline_id != ''"
  - id: buildkite-igb-readonly
    issuer: buildkite-oci
    condition: "claims.iss == 'https://agent.buildkite.com' && claims.organization_slug == 'sphr2k' && claims.build_branch == 'main' && claims.pipeline_id != ''"
  - id: cloudflare-example-admins
    issuer: cloudflare-oci
    condition: "claims.iss == 'https://issuer.example.invalid' && has(claims.groups) && 'example-admins' in claims.groups"
grants:
  - principal: buildkite-poc-pull-push
    oci: {repositories: [sphr2k/oci-gateway-poc], actions: [pull, push]}
  - principal: buildkite-igb-readonly
    oci: {repositories: [sphr2k/sample], actions: [pull]}
  - principal: cloudflare-example-admins
    oci: {repositories: ['sphr2k/*'], actions: [pull, push]}
`

func TestCloudflareGroupPolicy(t *testing.T) {
	a, _, err := ParsePolicy([]byte(groupPolicy))
	if err != nil {
		t.Fatal(err)
	}
	issuer := "https://issuer.example.invalid"
	cases := []struct {
		name               string
		claims             map[string]any
		repository, action string
		allow              bool
	}{
		{"admin pull", map[string]any{"iss": issuer, "groups": []string{"example-admins"}}, "sphr2k/sample", "pull", true},
		{"admin push", map[string]any{"iss": issuer, "groups": []string{"example-admins"}}, "sphr2k/sample", "push", true},
		{"missing group", map[string]any{"iss": issuer}, "sphr2k/sample", "pull", false},
		{"wrong group", map[string]any{"iss": issuer, "groups": []string{"other"}}, "sphr2k/sample", "pull", false},
		{"wrong issuer", map[string]any{"iss": "wrong", "groups": []string{"example-admins"}}, "sphr2k/sample", "pull", false},
		{"other repository", map[string]any{"iss": issuer, "groups": []string{"example-admins"}}, "other/sample", "pull", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			identity := &VerifiedIdentity{IssuerID: "cloudflare-oci", Claims: tc.claims}
			if got := a.Allowed(context.Background(), identity, tc.repository, tc.action); got != tc.allow {
				t.Fatalf("allowed %v, want %v", got, tc.allow)
			}
		})
	}
}
