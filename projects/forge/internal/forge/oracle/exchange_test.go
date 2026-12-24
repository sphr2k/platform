package oracle

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func jwt(expires time.Time) string {
	payload, _ := json.Marshal(map[string]any{"exp": expires.Unix()})
	return "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"
}

func TestExchange(t *testing.T) {
	status, reply := http.StatusOK, ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, secret, _ := r.BasicAuth()
		if r.URL.Path != "/oauth2/v1/token" || id != "client" || secret != "secret" {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		for name, want := range map[string]string{
			"requested_token_type": "urn:oci:token-type:oci-rpst", "subject_token": "github", "subject_token_type": "jwt",
			"public_key": "key", "res_type": "github", "rpst_exp": "20", // minutes
		} {
			if got := r.PostFormValue(name); got != want {
				t.Errorf("%s = %q, want %q", name, got, want)
			}
		}
		w.WriteHeader(status)
		_, _ = fmt.Fprint(w, reply)
	}))
	defer server.Close()
	e := New(server.URL, "client", "secret", "github")
	for _, c := range []struct {
		name, reply, err string
		status           int
	}{
		{"issued", fmt.Sprintf(`{"token":%q}`, jwt(time.Now().Add(20*time.Minute))), "", http.StatusOK},
		{"twelve hours", fmt.Sprintf(`{"token":%q}`, jwt(time.Now().Add(12*time.Hour))), "lifetime", http.StatusOK},
		{"no token", `{}`, "no session token", http.StatusOK},
		{"refused", `{"error":"unauthorized_client","error_description":"detail"}`, `401 "unauthorized_client"`, http.StatusUnauthorized},
		{"redirect", ``, "302", http.StatusFound},
	} {
		t.Run(c.name, func(t *testing.T) {
			status, reply = c.status, c.reply
			credential, err := e.Exchange(t.Context(), "github", "key")
			if c.err == "" {
				if err != nil || credential.Token == "" || time.Until(credential.ExpiresAt) > 20*time.Minute {
					t.Fatalf("exchange failed: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.err) || strings.Contains(err.Error(), "detail") {
				t.Fatalf("unexpected error %v", err)
			}
		})
	}
}
