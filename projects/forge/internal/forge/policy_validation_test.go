package forge

import (
	"strings"
	"testing"
)

func TestPolicyRejectsMixedAudienceAndGrantDomains(t *testing.T) {
	valid := `apiVersion: forge/v1
issuers:
  - {id: registry, issuer: https://issuer.test, audiences: [oci], usages: [oci]}
  - {id: sts, issuer: https://issuer.test, audiences: [sts], usages: [sts]}
principals:
  - {id: registry-principal, issuer: registry, condition: 'claims.sub == "ci"'}
  - {id: sts-principal, issuer: sts, condition: 'claims.sub == "admin"'}
grants:
  - principal: registry-principal
    oci: {repositories: ['sphr2k/*'], actions: [pull]}
  - principal: sts-principal
    github:
      scope: {owner: sphr2k, repositories: {selection: all}}
      permissions: {repository: {contents: read}}
`
	if _, _, err := ParsePolicy([]byte(valid)); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"same audience":      strings.Replace(valid, "audiences: [sts]", "audiences: [oci]", 1),
		"wrong grant usage":  strings.Replace(valid, "principal: sts-principal", "principal: registry-principal", 1),
		"unknown permission": strings.Replace(valid, "contents: read", "gists: write", 1),
	}
	for name, policy := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ParsePolicy([]byte(policy)); err == nil {
				t.Fatal("invalid policy unexpectedly accepted")
			}
		})
	}
}
