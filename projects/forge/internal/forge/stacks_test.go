package forge

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v4"
)

func stacksExample(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../config/forge/stacks.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestStackPolicy(t *testing.T) {
	example := stacksExample(t)
	for _, pair := range [][2]string{
		{"  web-app:\n", "  Web_App:\n"},
		{"    dispatch: true", "    dispatched: true"},
		{"read: [DNS Read]", "read: [DNS Write]"},
		{"read: [DNS Read]", "read: []"},
		{"write: [DNS Write]", "write: [Zone Write]"},
		{"stateBucket: example-state", "stateBucket: ''"},
		{"stateMaxTTL: 2h", "stateMaxTTL: 25h"},
		{"prefix: index/", "prefix: index"},
		{"dopplerProject: infra", "dopplerProject: ''"},
		// Half an identity would mix two repositories.
		{"    repositoryId: \"789\"\n", ""},
		{"    repository: example/hosts\n", ""},
		{"    repositoryId: \"789\"\n    repository: example/hosts\n", "    ownerId: \"789\"\n"},
		{"repository: example/hosts", "repository: hosts"},
		{"workflow: stacks.yml", "workflow: ''"},
		{"@refs/heads/main", "@main"},
		{"usages: [github-actions]", "usages: [sts]"},
	} {
		if _, _, err := ParsePolicy([]byte(strings.Replace(example, pair[0], pair[1], 1))); err == nil {
			t.Errorf("accepted %q", pair)
		}
	}
	if _, _, err := ParsePolicy([]byte(example[:strings.Index(example, "stackDefaults:")] + example[strings.Index(example, "stacks:\n"):])); err == nil {
		t.Error("accepted stacks without defaults")
	}
}

func TestStackOverrides(t *testing.T) {
	expand := func(override string) *PolicyConfig {
		t.Helper()
		var cfg PolicyConfig
		example := stacksExample(t)
		if err := yaml.Unmarshal([]byte(example[:strings.Index(example, "stacks:\n")]+"stacks:\n  one: {oracle: true"+override+"}\n"), &cfg); err != nil {
			t.Fatal(err)
		}
		if err := cfg.expandStacks(); err != nil {
			t.Fatal(err)
		}
		return &cfg
	}
	const shared = "example/ci/.github/workflows/shared.yml@refs/heads/main"
	for override, want := range map[string]struct {
		binding         ActionsBinding
		bucket, project string
	}{
		"": {ActionsBinding{OwnerID: "123", RepositoryID: "456", Repository: "example/infra", Workflow: "stacks.yml", Reusable: shared}, "example-state", "infra"},
		`, repositoryId: "789", repository: example/hosts`: {
			ActionsBinding{OwnerID: "123", RepositoryID: "789", Repository: "example/hosts", Workflow: "stacks.yml", Reusable: shared}, "example-state", "infra"},
		`, ownerId: "12", repositoryId: "789", repository: other/hosts, workflow: ci.yml, reusable: other/ci/.github/workflows/tofu.yml@refs/heads/main, stateBucket: other-state, dopplerProject: hosts`: {
			ActionsBinding{OwnerID: "12", RepositoryID: "789", Repository: "other/hosts", Workflow: "ci.yml", Reusable: "other/ci/.github/workflows/tofu.yml@refs/heads/main"}, "other-state", "hosts"},
	} {
		cfg := expand(override)
		for _, p := range cfg.Principals {
			want.binding.Event, want.binding.Ref = p.Actions.Event, mainRef
			if !reflect.DeepEqual(*p.Actions, want.binding) {
				t.Errorf("%q: %s is bound to %+v", override, p.ID, *p.Actions)
			}
		}
		for _, g := range cfg.Grants {
			if g.Doppler != nil && *g.Doppler != (DopplerGrant{Project: want.project, Config: "prd_one"}) || g.Cloudflare != nil && g.Cloudflare.R2.Buckets[0] != want.bucket {
				t.Errorf("%q: %s gets %+v %+v", override, g.Principal, g.Doppler, g.Cloudflare)
			}
		}
	}
}

func TestStackGrantsList(t *testing.T) {
	a, issuers, err := ParsePolicy([]byte(stacksExample(t)))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	a.issuers = testIssuers(key, issuers...)
	logger := slog.New(slog.DiscardHandler)
	handler := NewHTTPHandler(a, &Upstream{}, NewSTSHandler(a, nil, 1, logger), "https://example.org", logger)
	send := func(method, stack, event string, overrides map[string]any, status int) string {
		t.Helper()
		ref := "refs/heads/main"
		claims := actionsClaims()
		if event == pullRequestEvent {
			ref = "refs/pull/12/merge"
			claims["base_ref"] = "main"
		}
		maps.Copy(claims, map[string]any{
			audClaim: "forge-grants", "event_name": event, "ref": ref, "ref_protected": event != pullRequestEvent,
			"workflow_ref":     "example/infra/.github/workflows/stacks.yml@" + ref,
			"job_workflow_ref": testReusableRef, "job_workflow_sha": testReusableSHA,
		})
		maps.Copy(claims, overrides)
		r := httptest.NewRequest(method, grantsPath, nil)
		r.Header.Set("Authorization", "Bearer "+signClaims(t, key, claims))
		if stack != "" {
			r.Header.Set(stackHeader, stack)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: expected %d, got %d %s", stack, event, status, w.Code, w.Body)
		}
		return strings.TrimSpace(w.Body.String())
	}
	const account = `"account":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`
	const secrets = `{"type":"doppler","request":{"project":"infra","config":"prd_web_app"}}`
	plan := `{"grants":[{"type":"cloudflare-r2","request":{` + account + `,"ttl_seconds":7200,"r2":{"bucket":"example-state","prefix":"web-app/","actions":["HeadObject","GetObject"]}}},` +
		secrets + `,{"type":"cloudflare-api","request":{` + account + `,"ttl_seconds":1800,"api":[{"permissions":["Workers Scripts Read"]},{"zone":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","permissions":["DNS Read"]}]}}]}`
	apply := `{"grants":[{"type":"cloudflare-r2","request":{` + account + `,"ttl_seconds":7200,"r2":{"bucket":"example-state","prefix":"web-app/","actions":["HeadObject","GetObject","PutObject","DeleteObject"]}}},` +
		`{"type":"cloudflare-r2","request":{` + account + `,"r2":{"bucket":"example-state","prefix":"_backup/web-app/","actions":["PutObject"]}}},` +
		`{"type":"cloudflare-r2","request":{` + account + `,"r2":{"bucket":"example-data","prefix":"index/","actions":["GetObject","PutObject"]}}},` +
		secrets + `,{"type":"cloudflare-api","request":{` + account + `,"ttl_seconds":1800,"api":[{"permissions":["Workers Scripts Read","Workers Scripts Write"]},{"zone":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","permissions":["DNS Read","DNS Write"]}]}}]}`
	for event, want := range map[string]string{pullRequestEvent: plan, pushAction: apply, manualEvent: apply} {
		if got := send(http.MethodGet, "web-app", event, nil, http.StatusOK); got != want {
			t.Errorf("%s:\n got %s\nwant %s", event, got, want)
		}
	}
	host := send(http.MethodGet, "vm-host", pullRequestEvent, nil, http.StatusOK)
	if !strings.Contains(host, `{"type":"doppler","request":{"project":"hosts","config":"prd"}},{"type":"oracle"}]`) || strings.Contains(host, "web-app") {
		t.Errorf("unexpected grants %s", host)
	}
	send(http.MethodGet, "vm-host", manualEvent, nil, http.StatusForbidden)
	send(http.MethodGet, "other", pushAction, nil, http.StatusForbidden)
	send(http.MethodGet, "", pushAction, nil, http.StatusForbidden)
	// Naming a stack is no proof: only the shared workflow called from main by the stacks' own caller may do it.
	for claim, value := range map[string]string{
		"workflow_ref":     "example/infra/.github/workflows/web-app.yml@refs/heads/main",
		"job_workflow_ref": "example/infra/.github/workflows/stacks.yml@refs/heads/main",
		"ref_protected":    "false",
	} {
		send(http.MethodGet, "web-app", pushAction, map[string]any{claim: value}, http.StatusForbidden)
	}
	// Each repository gets only its own stacks, whichever name its job sends.
	hosts := func(event string) map[string]any {
		ref := map[string]string{pullRequestEvent: "refs/pull/12/merge"}[event]
		return map[string]any{"repository_id": "789", "repository": "example/hosts", "workflow_ref": "example/hosts/.github/workflows/stacks.yml@" + cmp.Or(ref, mainRef)}
	}
	for _, event := range []string{pullRequestEvent, pushAction} {
		if got := send(http.MethodGet, "vm-worker", event, hosts(event), http.StatusOK); !strings.Contains(got, `"prefix":"vm-worker/"`) ||
			!strings.Contains(got, `"ttl_seconds":10800`) || !strings.Contains(got, `{"project":"hosts","config":"prd_vm_worker"}},{"type":"oracle"}]`) {
			t.Errorf("unexpected grants %s", got)
		}
		send(http.MethodGet, "vm-worker", event, nil, http.StatusForbidden)
		send(http.MethodGet, "vm-host", event, hosts(event), http.StatusForbidden)
		send(http.MethodGet, "web-app", event, hosts(event), http.StatusForbidden)
	}
	send(http.MethodGet, "web-app", pushAction, map[string]any{audClaim: "forge-doppler"}, http.StatusUnauthorized)
	send(http.MethodPost, "web-app", pushAction, nil, http.StatusNotFound)

	// Every listed request must pass the decoder and the check of its own exchange, but no longer state session.
	for _, id := range []string{"web-app-plan", "web-app-apply"} {
		for _, g := range a.heldGrants([]string{id}) {
			q, ok := g.Request.(exchangeRequest)
			if !ok {
				continue
			}
			body, _ := json.Marshal(q)
			r := httptest.NewRequest(http.MethodPost, r2Path, bytes.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			var decoded exchangeRequest
			ttl, valid := decoded.decode(httptest.NewRecorder(), r, a.cloudflare, g.Type)
			if !valid || !a.coversCloudflare([]string{id}, decoded, ttl) {
				t.Errorf("%s: listed request is refused: %s", id, body)
			}
			if q.R2 != nil && q.R2.Prefix == "web-app/" && a.coversCloudflare([]string{id}, decoded, ttl+time.Second) {
				t.Errorf("%s: state session outlasts its grant", id)
			}
		}
	}
}
