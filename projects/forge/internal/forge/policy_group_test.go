package forge

import (
	"context"
	"os"
	"testing"
)

func TestCloudflareGroupPolicy(t *testing.T) {
	raw, err := os.ReadFile("../../test/forge/fixtures/policy.poc.json")
	if err != nil {
		t.Fatal(err)
	}
	a, _, err := ParsePolicy(raw)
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
