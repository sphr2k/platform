package doppler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testIssuer = "issuer-secret"
	testKey    = "test-returned-secret"
	testScope  = "project1"
	testConfig = "ci_prd"
)

var testNow = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func response(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

func requestPayload(t *testing.T, req *http.Request) createRequest {
	t.Helper()
	var payload createRequest
	if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
		t.Errorf("decode creation request: %v", err)
	}
	return payload
}

func tokenResponse(payload createRequest, change func(map[string]any)) *http.Response {
	token := map[string]any{
		"name": payload.Name, "key": testKey, "project": payload.Project, "config": payload.Config,
		"access": payload.Access, "expires_at": time.Unix(payload.ExpireAt, 0).UTC(),
	}
	if change != nil {
		change(token)
	}
	data, _ := json.Marshal(map[string]any{"token": token})
	return response(http.StatusOK, string(data))
}

func newProvider(t *testing.T, path string, capacity int, transport transportFunc) *Provider {
	t.Helper()
	p, err := New(testIssuer, path, capacity, &http.Client{Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	p.now = func() time.Time { return testNow }
	return p
}

func TestIssueUsesExactScopeAndPersistsOnlyReservation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "doppler.json")
	tokens := 0
	p := newProvider(t, path, 2, func(req *http.Request) (*http.Response, error) {
		tokens++
		if req.Method != http.MethodPost || req.URL.String() != createURL ||
			req.Header.Get("Authorization") != "Bearer "+testIssuer ||
			req.Header.Get("Content-Type") != "application/json" {
			t.Error("unexpected Doppler creation request")
		}
		payload := requestPayload(t, req)
		if payload.Project != testScope || payload.Config != testConfig || payload.Access != "read" ||
			payload.ExpireAt != testNow.Add(time.Minute).Unix() || !strings.HasPrefix(payload.Name, "forge-") {
			t.Errorf("unexpected creation fields: %+v", payload)
		}
		ledger, err := readLedger(path)
		if err != nil || len(ledger.Reservations) != tokens ||
			!ledger.Reservations[payload.Name].Equal(testNow.Add(time.Minute+expiryGrace)) {
			t.Error("request reached Doppler without a fresh durable reservation")
		}
		return tokenResponse(payload, func(token map[string]any) {
			token["key"] = fmt.Sprintf("job-token-%d", tokens)
		}), nil
	})

	for i := 1; i <= 2; i++ {
		credential, err := p.Issue(context.Background(), testScope, testConfig, time.Minute)
		if err != nil || credential.Token != fmt.Sprintf("job-token-%d", i) || !credential.ExpiresAt.Equal(testNow.Add(time.Minute)) {
			t.Fatalf("issue job %d: unexpected credential or error %v", i, err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(data), testIssuer) || strings.Contains(string(data), "job-token") {
		t.Fatal("ledger unreadable or contained a credential")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("ledger permissions differ from 0600")
	}
}

func TestIssueRejectsInvalidRequestAndResponse(t *testing.T) {
	for _, test := range []struct {
		name  string
		field string
		value any
	}{
		{"wrong project", "project", "elsewhere"},
		{"sibling config", "config", "ci_prd_readonly"},
		{"write access", "access", "read/write"},
		{"missing expiry", "expires_at", nil},
		{"past expiry", "expires_at", testNow.Add(-time.Second)},
		{"excess lifetime", "expires_at", testNow.Add(time.Minute + time.Second)},
		{"issuer echoed", "key", testIssuer},
		{"mismatched name", "name", "unexpected"},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := newProvider(t, filepath.Join(t.TempDir(), "state"), 1, func(req *http.Request) (*http.Response, error) {
				return tokenResponse(requestPayload(t, req), func(token map[string]any) {
					token[test.field] = test.value
				}), nil
			})
			credential, err := p.Issue(context.Background(), testScope, testConfig, time.Minute)
			if !errors.Is(err, ErrUpstream) || credential != (Credential{}) {
				t.Fatalf("invalid response yielded a credential or unexpected error: %v", err)
			}
			if test.field == "expires_at" && (test.value == nil || test.name == "excess lifetime") {
				p.now = func() time.Time { return testNow.Add(time.Minute + expiryGrace) }
				if _, err := p.Issue(context.Background(), testScope, testConfig, time.Minute); !errors.Is(err, ErrCapacity) {
					t.Fatalf("unexpected lifetime released capacity early: %v", err)
				}
			}
		})
	}

	p := newProvider(t, filepath.Join(t.TempDir(), "state"), 1, func(*http.Request) (*http.Response, error) {
		t.Error("invalid request reached Doppler")
		return nil, ErrUpstream
	})
	for _, ttl := range []time.Duration{0, time.Second / 2, time.Second + time.Millisecond, MaxTTL + time.Second} {
		if _, err := p.Issue(context.Background(), testScope, testConfig, ttl); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("invalid TTL %s returned %v", ttl, err)
		}
	}
	if _, err := p.Issue(context.Background(), testScope, "prd/*", time.Minute); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("wildcard returned %v", err)
	}
}

func TestParallelIssuanceUsesSharedCapacity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	const capacity = 3
	var requests atomic.Int32
	transport := func(req *http.Request) (*http.Response, error) {
		requests.Add(1)
		return tokenResponse(requestPayload(t, req), nil), nil
	}
	first := newProvider(t, path, capacity, transport)
	second := newProvider(t, path, capacity, transport)
	var group sync.WaitGroup
	for i := range 12 {
		p := first
		if i%2 == 0 {
			p = second
		}
		group.Go(func() {
			if _, err := p.Issue(context.Background(), testScope, testConfig, time.Minute); err != nil && !errors.Is(err, ErrCapacity) {
				t.Errorf("unexpected concurrent error: %v", err)
			}
		})
	}
	group.Wait()
	if requests.Load() != capacity {
		t.Fatalf("Doppler received %d requests, want %d", requests.Load(), capacity)
	}
}

func TestAmbiguousFailureRemainsReservedAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	first := newProvider(t, path, 1, func(req *http.Request) (*http.Response, error) {
		payload := requestPayload(t, req)
		state, err := readLedger(path)
		if err != nil || !state.Reservations[payload.Name].Equal(testNow.Add(time.Minute+expiryGrace)) {
			t.Fatal("reservation missing while the upstream request is in flight")
		}
		return nil, fmt.Errorf("transport timed out with %s", testIssuer)
	})
	if _, err := first.Issue(context.Background(), testScope, testConfig, time.Minute); err != ErrUpstream {
		t.Fatalf("transport error was not redacted: %v", err)
	}
	calls := 0
	reopened := newProvider(t, path, 1, func(req *http.Request) (*http.Response, error) {
		calls++
		return tokenResponse(requestPayload(t, req), nil), nil
	})
	ctx := context.Background()
	reopened.now = func() time.Time { return testNow.Add(time.Minute + expiryGrace - time.Second) }
	if _, err := reopened.Issue(ctx, testScope, testConfig, time.Minute); !errors.Is(err, ErrCapacity) {
		t.Fatalf("ambiguous request failed to hold capacity after reopen: %v", err)
	}
	reopened.now = func() time.Time { return testNow.Add(time.Minute + expiryGrace) }
	if _, err := reopened.Issue(ctx, testScope, testConfig, time.Minute); err != nil || calls != 1 {
		t.Fatalf("expired reservation failed to release capacity: %v", err)
	}
}

func TestRateLimitPersistsAcrossReopen(t *testing.T) {
	for _, header := range []string{"60", testNow.Add(time.Minute).Format(http.TimeFormat)} {
		t.Run(header, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state")
			first := newProvider(t, path, 1, func(*http.Request) (*http.Response, error) {
				res := response(http.StatusTooManyRequests, testIssuer)
				res.Header.Set("Retry-After", header)
				return res, nil
			})
			ctx := context.Background()
			if _, err := first.Issue(ctx, testScope, testConfig, time.Minute); !errors.Is(err, ErrRateLimited) || RetryAfter(err) != time.Minute {
				t.Fatalf("expected one-minute sanitized rate limit, got %v (%s)", err, RetryAfter(err))
			}
			var calls int
			reopened := newProvider(t, path, 1, func(req *http.Request) (*http.Response, error) {
				calls++
				return tokenResponse(requestPayload(t, req), nil), nil
			})
			reopened.now = func() time.Time { return testNow.Add(25 * time.Second) }
			if _, err := reopened.Issue(ctx, testScope, testConfig, time.Minute); !errors.Is(err, ErrRateLimited) || RetryAfter(err) != 35*time.Second {
				t.Fatalf("expected remaining cooldown after reopen, got %v (%s)", err, RetryAfter(err))
			}
			reopened.now = func() time.Time { return testNow.Add(time.Minute) }
			if _, err := reopened.Issue(ctx, testScope, testConfig, time.Minute); err != nil || calls != 1 {
				t.Fatalf("cooldown did not lift or definite rejection retained a slot: %v", err)
			}
		})
	}
}

func TestQuotaDoesNotExposeErrorOrConsumeReservation(t *testing.T) {
	calls := 0
	p := newProvider(t, filepath.Join(t.TempDir(), "state"), 1, func(req *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return response(http.StatusBadRequest, `{"messages":["Your workplace has reached its limit of 50 service tokens","issuer-secret"]}`), nil
		}
		return tokenResponse(requestPayload(t, req), nil), nil
	})
	ctx := context.Background()
	if _, err := p.Issue(ctx, testScope, testConfig, time.Minute); err != ErrQuota {
		t.Fatalf("expected sanitized quota error, got %v", err)
	}
	if _, err := p.Issue(ctx, testScope, testConfig, time.Minute); err != nil || calls != 2 {
		t.Fatalf("definite quota rejection retained a reservation: %v", err)
	}
}

func TestCorruptStateFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	p := newProvider(t, path, 1, func(*http.Request) (*http.Response, error) {
		t.Error("corrupt state led to issuing a token")
		return nil, ErrUpstream
	})
	if err := os.WriteFile(path, []byte(`{"version":1,"reservations":null}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(testIssuer, path, 1, nil); !errors.Is(err, ErrState) {
		t.Fatalf("opening corrupt state returned %v", err)
	}
	if _, err := p.Issue(context.Background(), testScope, testConfig, time.Minute); !errors.Is(err, ErrState) {
		t.Fatalf("issuing with corrupt state returned %v", err)
	}
}

func TestIssueDoesNotFollowRedirect(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	calls := 0
	p := newProvider(t, path, 1, func(*http.Request) (*http.Response, error) {
		calls++
		res := response(http.StatusTemporaryRedirect, "")
		res.Header.Set("Location", "https://api.doppler.com/elsewhere")
		return res, nil
	})
	if _, err := p.Issue(context.Background(), testScope, testConfig, time.Minute); err != ErrUpstream || calls != 1 {
		t.Fatalf("redirect was accepted or followed, got %v", err)
	}
}

func TestMissingInitializedStateFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	p := newProvider(t, path, 1, func(*http.Request) (*http.Response, error) {
		t.Error("missing state led to issuing a token")
		return nil, ErrUpstream
	})
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Issue(context.Background(), testScope, testConfig, time.Minute); !errors.Is(err, ErrState) {
		t.Fatalf("issuing with missing state returned %v", err)
	}
	if _, err := New(testIssuer, path, 1, nil); !errors.Is(err, ErrState) {
		t.Fatalf("reopening missing state returned %v", err)
	}
}
