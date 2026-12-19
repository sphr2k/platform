package cloudflare

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestInfrastructureAPIPermissionMatrix(t *testing.T) {
	// KV IDs are from the account permission-group API documentation. The
	// remaining distinct IDs model discovery for this synthetic account.
	matrix := []struct {
		operation, scope, read, write, readID, writeID string
	}{
		{"KV namespaces and keys", accountScope, "Workers KV Storage Read", "Workers KV Storage Write", "8b47d2786a534c08a1f94ee8f9f599ef", "f7f0eda5697f475c90846e879bab8666"},
		{"R2 buckets and lifecycle", accountScope, "Workers R2 Storage Read", "Workers R2 Storage Write", fmt.Sprintf("%032x", 1), fmt.Sprintf("%032x", 2)},
		{"Access apps", accountScope, "Access: Apps Read", "Access: Apps Write", fmt.Sprintf("%032x", 3), fmt.Sprintf("%032x", 4)},
		{"Access policies", accountScope, "Access: Policies Read", "Access: Policies Write", fmt.Sprintf("%032x", 5), fmt.Sprintf("%032x", 6)},
		{"Access apps and policies", accountScope, "Access: Apps and Policies Read", "Access: Apps and Policies Write", fmt.Sprintf("%032x", 7), fmt.Sprintf("%032x", 8)},
		{"Access zone apps and policies", zoneScope, "Access: Apps and Policies Read", "Access: Apps and Policies Write", fmt.Sprintf("%032x", 9), fmt.Sprintf("%032x", 10)},
		{"Access service tokens", accountScope, "Access: Service Tokens Read", "Access: Service Tokens Write", fmt.Sprintf("%032x", 11), fmt.Sprintf("%032x", 12)},
		{"MCP portals, servers and mappings", accountScope, "MCP Portals Read", "MCP Portals Write", fmt.Sprintf("%032x", 13), fmt.Sprintf("%032x", 14)},
		{"KV namespace metadata", accountScope, "Workers KV Storage Metadata Read", "", fmt.Sprintf("%032x", 15), ""},
		{"R2 bucket metadata", accountScope, "Workers R2 Storage Metadata Read", "", fmt.Sprintf("%032x", 16), ""},
	}
	var boundary APIBoundary
	for _, row := range matrix {
		names := &boundary.Account
		if row.scope == zoneScope {
			names = &boundary.Zone
		}
		*names = append(*names, row.read)
		if row.write != "" {
			*names = append(*names, row.write)
		}
	}
	var discovery []apiPermissionGroup
	for _, row := range matrix {
		discovery = append(discovery, apiPermissionGroup{Name: row.read, ID: row.readID, Selectable: true, Scopes: []string{row.scope}})
		if row.write != "" {
			discovery = append(discovery, apiPermissionGroup{Name: row.write, ID: row.writeID, Selectable: true, Scopes: []string{row.scope}})
		}
	}
	for i, name := range []string{"Account API Tokens Write", "API Tokens Read", "Account Members Write", "Members Read", "Zero Trust Write"} {
		discovery = append(discovery, apiPermissionGroup{Name: name, ID: fmt.Sprintf("%032x", 100+i), Selectable: true, Scopes: []string{accountScope}})
	}
	var expected apiPolicy
	var earliestExpiry time.Time
	posts := 0
	transport := apiTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == apiPath+"/permission_groups" && r.Method == http.MethodGet {
			data, err := json.Marshal(discovery)
			if err != nil {
				t.Fatal(err)
			}
			return apiReply(200, `{"success":true,"result":`+string(data)+"}")
		}
		if r.URL.Path == apiPath && r.Method == http.MethodGet {
			return apiList()
		}
		if r.URL.Path != apiPath || r.Method != http.MethodPost || r.URL.Host != "api.cloudflare.com" {
			t.Fatal("unexpected exchange path")
		}
		posts++
		var created apiCreate
		if err := json.NewDecoder(r.Body).Decode(&created); err != nil {
			t.Fatal(err)
		}
		if !sameAPIPolicies([]apiPolicy{expected}, created.Policies) || len(created.Policies) != 1 ||
			created.Expires.Before(earliestExpiry) || created.Expires.After(time.Now().Truncate(time.Second).Add(time.Minute)) {
			t.Fatal("unexpected native group, resource or expiration", created.Policies, created.Expires)
		}
		return apiCreated(apiZone, created)
	})
	a, err := newAPI(t.Context(), boundary, apiAccount, apiRoot, 100, time.Hour, nil, transport)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range matrix {
		t.Run(row.operation, func(t *testing.T) {
			id, zone := apiAccount, ""
			if row.scope == zoneScope {
				id, zone = apiZone, apiZone
			}
			for _, request := range [][2]string{{row.read, row.readID}, {row.write, row.writeID}} {
				group, groupID := request[0], request[1]
				if group == "" {
					continue
				}
				grant := APIGrant{Zone: zone, Permissions: []string{group}}
				if !CoversAPI([]APIGrant{grant}, []APIGrant{grant}) {
					t.Fatal("native group denied")
				}
				expected = apiPolicy{"allow", map[string]string{row.scope + "." + id: "*"}, []apiObjectID{{groupID}}}
				earliestExpiry = time.Now().Truncate(time.Second).Add(time.Minute)
				issued, err := a.Issue(t.Context(), []APIGrant{grant}, time.Minute)
				if err != nil || issued.(apiCredential).Token != "issued" {
					t.Fatal("could not exchange native group", err)
				}
			}
			readGrant := APIGrant{Zone: zone, Permissions: []string{row.read}}
			for _, bad := range []APIGrant{
				{Zone: apiOther, Permissions: []string{row.read}},
				{Zone: zone, Permissions: []string{row.write}},
			} {
				if CoversAPI([]APIGrant{readGrant}, []APIGrant{bad}) {
					t.Fatal("plan grant authorized the wrong scope or a write")
				}
			}
		})
	}
	for _, bad := range []APIGrant{
		{Permissions: []string{"Account API Tokens Write"}}, {Permissions: []string{"API Tokens Read"}},
		{Permissions: []string{"Account Members Write"}}, {Permissions: []string{"Members Read"}},
		{Permissions: []string{"Zero Trust Write"}}, {Permissions: []string{"MCP Portals Edit"}},
		{Zone: apiZone, Permissions: []string{"MCP Portals Read"}}, {Zone: apiZone, Permissions: []string{"Workers R2 Storage Read"}},
		{Zone: apiZone, Permissions: []string{"Workers KV Storage Read"}}, {Zone: apiZone, Permissions: []string{"Access: Service Tokens Read"}},
	} {
		if got, err := a.Issue(t.Context(), []APIGrant{bad}, time.Minute); got != nil || err == nil || strings.Contains(err.Error(), apiRoot) {
			t.Fatal("unapproved API group was issued or error disclosed the root")
		}
	}
	if posts != 18 {
		t.Fatalf("got %d token requests, want 18", posts)
	}
}
