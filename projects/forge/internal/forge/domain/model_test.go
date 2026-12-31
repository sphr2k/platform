package domain

import "testing"

func scope(mode string, names ...string) Scope {
	return Scope{Owner: "sphr2k", Repositories: RepositorySelection{Selection: mode, Names: names}}
}
func perms(repo map[string]string) PermissionSet    { return PermissionSet{Repository: repo} }
func request(s Scope, p PermissionSet) TokenRequest { return TokenRequest{Scope: s, Permissions: p} }
func TestGrantsAreAdditiveOnlyPerResource(t *testing.T) {
	grants := []Grant{
		{Scope: scope("all"), Permissions: perms(map[string]string{"contents": "read"})},
		{Scope: scope("selected", "homelab"), Permissions: perms(map[string]string{"contents": "write"})},
		{Scope: scope("selected", "homelab"), Permissions: perms(map[string]string{"issues": "write"})},
		{Scope: scope("selected", "other"), Permissions: perms(map[string]string{"actions": "write"})},
	}
	cases := []struct {
		name    string
		request TokenRequest
		want    bool
	}{
		{"all read", request(scope("all"), perms(map[string]string{"contents": "read"})), true},
		{"all write must not inherit repo grant", request(scope("all"), perms(map[string]string{"contents": "write"})), false},
		{"two additive grants same repo", request(scope("selected", "homelab"), perms(map[string]string{"contents": "write", "issues": "read"})), true},
		{"write permits read", request(scope("selected", "homelab"), perms(map[string]string{"contents": "read"})), true},
		{"no cross-product", request(scope("selected", "other"), perms(map[string]string{"contents": "write", "actions": "write"})), false},
		{"multi repo atomic failure", request(scope("selected", "homelab", "other"), perms(map[string]string{"contents": "write"})), false},
		{"all selected as subset", request(scope("selected", "homelab", "other"), perms(map[string]string{"contents": "read"})), true},
		{"out of owner", request(Scope{Owner: "other", Repositories: RepositorySelection{Selection: "all"}}, perms(map[string]string{"contents": "read"})), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Covers(grants, tc.request); got != tc.want {
				t.Errorf("Covers=%t want=%t", got, tc.want)
			}
		})
	}
}
func TestOrganizationPermissionIndependent(t *testing.T) {
	repoOnly := Grant{Scope: scope("all"), Permissions: perms(map[string]string{"contents": "write"})}
	org := Grant{Scope: scope("all"), Permissions: PermissionSet{Organization: map[string]string{"members": "read"}}}
	req := request(scope("selected", "homelab"), PermissionSet{Repository: map[string]string{"contents": "read"}, Organization: map[string]string{"members": "read"}})
	if Covers([]Grant{repoOnly}, req) {
		t.Fatal("repository grants must not grant organization permissions")
	}
	if !Covers([]Grant{repoOnly, org}, req) {
		t.Fatal("independent org grant should authorize")
	}
}

// The token can read the metadata of every repository it names, so these must be granted as well.
func TestOrganizationRequestNamesGrantedRepositories(t *testing.T) {
	members := PermissionSet{Organization: map[string]string{"members": "read"}}
	grants := []Grant{{Scope: scope("selected", "homelab", "app-*"), Permissions: members}}
	for _, tc := range []struct {
		scope Scope
		want  bool
	}{
		{scope("selected", "homelab", "app-web"), true},
		{scope("selected", "homelab", "other"), false},
		{scope("all"), false},
	} {
		if got := Covers(grants, request(tc.scope, members)); got != tc.want {
			t.Errorf("Covers(%+v) = %t, want %t", tc.scope.Repositories, got, tc.want)
		}
	}
	if Covers([]Grant{{Scope: scope("selected", "*"), Permissions: members}}, request(scope("all"), members)) {
		t.Error("a name pattern covers all repositories")
	}
}
func TestInvalidRequestsDeny(t *testing.T) {
	cases := []TokenRequest{
		request(scope("selected"), perms(map[string]string{"contents": "read"})),
		request(scope("all", "homelab"), perms(map[string]string{"contents": "read"})),
		request(scope("selected", "homelab", "homelab"), perms(map[string]string{"contents": "read"})),
		request(scope("selected", "homelab"), perms(map[string]string{"gists": "write"})),
		request(scope("selected", "homelab"), perms(map[string]string{"contents": "admin"})),
		request(scope("selected", "homelab"), PermissionSet{}),
	}
	for i, r := range cases {
		if err := ValidateRequest(r); err == nil {
			t.Errorf("case %d should be rejected", i)
		}
	}
}
