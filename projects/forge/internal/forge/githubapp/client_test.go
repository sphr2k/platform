package githubapp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-github/v75/github"
	"github.com/sphr2k/forge/internal/forge/domain"
)

func TestInstallationTokensAreFreshAndScoped(t *testing.T) {
	for _, selection := range []string{"all", "selected"} {
		t.Run(selection, func(t *testing.T) {
			var mu sync.Mutex
			mintCount, revokeCount := 0, 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == "GET" && r.URL.Path == "/users/sphr2k/installation":
					_, _ = w.Write([]byte(`{"id":11,"account":{"login":"sphr2k","type":"User"},"repository_selection":"all"}`))
				case r.Method == "GET" && r.URL.Path == "/repos/sphr2k/homelab/installation":
					_, _ = w.Write([]byte(`{"id":11,"account":{"login":"sphr2k","type":"User"},"repository_selection":"all"}`))
				case r.Method == "POST" && r.URL.Path == "/app/installations/11/access_tokens":
					var body map[string]json.RawMessage
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Errorf("decode: %v", err)
					}
					if _, ok := body["permissions"]; !ok {
						t.Error("explicit permissions missing")
					}
					_, hasRepos := body["repositories"]
					if (selection == "selected") != hasRepos {
						t.Errorf("unexpected repositories field: %v", body)
					}
					mu.Lock()
					mintCount++
					n := mintCount
					mu.Unlock()
					repos := ""
					if selection == "selected" {
						repos = `,"repositories":[{"name":"homelab","full_name":"sphr2k/homelab","owner":{"login":"sphr2k"}}]`
					}
					_, _ = fmt.Fprintf(w, `{"token":"test-token-%d","expires_at":"%s","permissions":{"contents":"write","metadata":"read"}%s}`, n, time.Now().Add(time.Hour).UTC().Format(time.RFC3339), repos)
				case r.Method == "DELETE" && r.URL.Path == "/installation/token":
					mu.Lock()
					revokeCount++
					mu.Unlock()
					w.WriteHeader(204)
				default:
					t.Errorf("unexpected HTTP %s %s", r.Method, r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			api := github.NewClient(srv.Client())
			parsed, _ := url.Parse(srv.URL + "/")
			api.BaseURL = parsed
			client := NewClient(api, http.DefaultTransport)
			req := domain.TokenRequest{Scope: domain.Scope{Owner: "sphr2k", Repositories: domain.RepositorySelection{Selection: selection}}, Permissions: domain.PermissionSet{Repository: map[string]string{"contents": "write"}}}
			if selection == "selected" {
				req.Scope.Repositories.Names = []string{"homelab"}
			}
			first, err := client.Issue(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			second, err := client.Issue(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if first.Value == second.Value || mintCount != 2 || revokeCount != 0 {
				t.Errorf("tokens %s / %s mint=%d revoke=%d", first.Value, second.Value, mintCount, revokeCount)
			}
		})
	}
}
func TestProviderPermissionMismatchRevokes(t *testing.T) {
	var revoked bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/installation") && r.Method == "GET":
			_, _ = w.Write([]byte(`{"id":11,"account":{"login":"sphr2k"},"repository_selection":"all"}`))
		case strings.HasSuffix(r.URL.Path, "/access_tokens"):
			_, _ = fmt.Fprintf(w, `{"token":"mismatched","expires_at":"%s","permissions":{"contents":"read"},"repositories":[{"name":"homelab","full_name":"sphr2k/homelab","owner":{"login":"sphr2k"}}]}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		case r.URL.Path == "/installation/token" && r.Method == "DELETE":
			if r.Header.Get("Authorization") != "Bearer mismatched" {
				t.Error("incorrect revoke bearer")
			}
			revoked = true
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	api := github.NewClient(srv.Client())
	parsed, _ := url.Parse(srv.URL + "/")
	api.BaseURL = parsed
	req := domain.TokenRequest{Scope: domain.Scope{Owner: "sphr2k", Repositories: domain.RepositorySelection{Selection: "selected", Names: []string{"homelab"}}}, Permissions: domain.PermissionSet{Repository: map[string]string{"contents": "write"}}}
	token, err := NewClient(api, http.DefaultTransport).Issue(context.Background(), req)
	if err == nil || token.Value != "" || !revoked {
		t.Fatalf("mismatch must fail and revoke; token=%q err=%v revoked=%t", token.Value, err, revoked)
	}
}
