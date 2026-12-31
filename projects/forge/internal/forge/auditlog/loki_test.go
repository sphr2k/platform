package auditlog

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// fakeLoki answers with the statuses in turn, then with 204, and keeps the accepted lines.
type fakeLoki struct {
	t        *testing.T
	statuses []int
	pushes   int
	accepted []string
}

func (f *fakeLoki) RoundTrip(r *http.Request) (*http.Response, error) {
	if user, token, _ := r.BasicAuth(); r.URL.String() != "https://loki.test/loki/api/v1/push" || user != "42" || token != "canary-token" {
		f.t.Errorf("push to %s as %q", r.URL, user)
	}
	var body struct {
		Streams []struct {
			Stream map[string]string `json:"stream"`
			Values [][2]string       `json:"values"`
		} `json:"streams"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Streams) != 1 || body.Streams[0].Stream["service_name"] != "forge" {
		f.t.Errorf("push %+v: %v", body, err)
	}
	status := http.StatusNoContent
	if f.pushes < len(f.statuses) {
		status = f.statuses[f.pushes]
	}
	f.pushes++
	if status == http.StatusNoContent {
		for _, value := range body.Streams[0].Values {
			f.accepted = append(f.accepted, value[1])
		}
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(""))}, nil
}

func start(t *testing.T, statuses ...int) (*slog.Logger, *Loki, *fakeLoki, *bytes.Buffer) {
	server, local := &fakeLoki{t: t, statuses: statuses}, &bytes.Buffer{}
	loki := Start("https://loki.test/", "42", "canary-token", &http.Client{Transport: server}, slog.New(slog.NewJSONHandler(local, nil)))
	return slog.New(slog.NewJSONHandler(loki, nil)), loki, server, local
}

func TestDelivery(t *testing.T) {
	for name, tc := range map[string]struct {
		statuses         []int
		pushes, accepted int
	}{
		"accepted":           {nil, 1, 1},
		"repeated":           {[]int{503, 429, 401}, 4, 1},
		"invalid is dropped": {[]int{400}, 1, 0},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				log, loki, server, local := start(t, tc.statuses...)
				log.Info("forge started")
				log.Info("audit", "event", "forge.sts.exchange", "outcome", "allowed")
				time.Sleep(time.Minute)
				synctest.Wait()
				if server.pushes != tc.pushes || len(server.accepted) != tc.accepted {
					t.Errorf("%d pushes with %q", server.pushes, server.accepted)
				}
				if tc.accepted == 1 && !strings.Contains(server.accepted[0], `"event":"forge.sts.exchange","outcome":"allowed"`) {
					t.Errorf("Loki has %q", server.accepted)
				}
				if failures := strings.Count(local.String(), "audit delivery failed"); failures != len(tc.statuses) {
					t.Errorf("%d failures in the local log: %s", failures, local)
				}
				if strings.Contains(local.String(), "canary-token") {
					t.Error("the local log contains the token")
				}
				loki.Close(t.Context())
			})
		})
	}
}

func TestCloseDeliversTheRest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log, loki, server, _ := start(t, 503)
		log.Info("audit", "event", "first")
		synctest.Wait()
		log.Info("audit", "event", "second")
		ctx, cancel := context.WithTimeout(t.Context(), time.Second/2)
		defer cancel()
		loki.Close(ctx)
		if len(server.accepted) != 2 {
			t.Errorf("Loki has %q", server.accepted)
		}
	})
}

func TestAnOutageDoesNotBlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		statuses := make([]int, 100)
		for i := range statuses {
			statuses[i] = 503
		}
		log, loki, _, local := start(t, statuses...)
		started := time.Now()
		for range queueSize + batchSize + 1 {
			log.Info("audit", "event", "forge.sts.exchange")
		}
		if waited := time.Since(started); waited != 0 {
			t.Errorf("the caller waited %s", waited)
		}
		loki.Close(t.Context())
		if !strings.Contains(local.String(), "the queue is full") {
			t.Error("a lost event is not in the local log")
		}
	})
}
