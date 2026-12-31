package telemetry

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
)

func TestDelivery(t *testing.T) {
	var mu sync.Mutex
	received := map[string]string{}
	refuse := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Header.Get("Authorization") != "Basic canary=" {
			t.Errorf("%s with %q: %v", r.URL, r.Header.Get("Authorization"), err)
		}
		mu.Lock()
		defer mu.Unlock()
		// The first logs meet an outage.
		if r.URL.Path == "/otlp/v1/logs" && refuse {
			refuse = false
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		received[r.URL.Path] += string(body)
	}))
	defer server.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", server.URL+"/otlp")
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=Basic%20canary=")
	t.Setenv("OTEL_SERVICE_NAME", "forge-test")

	var local bytes.Buffer
	handler, stop, err := Start(t.Context(), "v1.2.3", slog.New(slog.NewJSONHandler(&local, nil)))
	if err != nil {
		t.Fatal(err)
	}
	slog.New(handler).Info("audit", "event", "forge.sts.exchange", "requested", map[string]any{"project": "sample"})
	counter, err := otel.Meter("test").Int64Counter("test.counter")
	if err != nil {
		t.Fatal(err)
	}
	counter.Add(t.Context(), 1)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	stop(ctx)

	mu.Lock()
	defer mu.Unlock()
	for path, texts := range map[string][]string{
		"/otlp/v1/logs":    {"forge-test", "v1.2.3", "audit", "forge.sts.exchange", "project", "sample"},
		"/otlp/v1/metrics": {"forge-test", "test.counter", "go.goroutine.count"},
	} {
		for _, text := range texts {
			if !strings.Contains(received[path], text) {
				t.Errorf("%s did not receive %q", path, text)
			}
		}
	}
	if strings.Contains(local.String(), "canary") {
		t.Error("the local log contains the credential")
	}
}
