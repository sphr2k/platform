// Package auditlog keeps the audit events of Forge in Grafana Loki, outside the machine that wrote them.
package auditlog

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	queueSize   = 1000
	batchSize   = 100
	pushTimeout = 10 * time.Second
	maxDelay    = time.Minute
)

// Loki is a second destination for the lines of a slog.JSONHandler. It takes only the audit events. A request never
// waits for it: delivery runs in the background and a failure shows in the local log only.
type Loki struct {
	endpoint, user, token string
	client                *http.Client
	// log must not write to this Loki.
	log   *slog.Logger
	lines chan [2]string
	stop  context.CancelFunc
	done  chan struct{}
}

// Start sends to the Loki at address with an access token that needs only logs:write.
func Start(address, user, token string, client *http.Client, log *slog.Logger) *Loki {
	ctx, stop := context.WithCancel(context.Background())
	l := &Loki{endpoint: strings.TrimSuffix(address, "/") + "/loki/api/v1/push", user: user, token: token,
		client: client, log: log, lines: make(chan [2]string, queueSize), stop: stop, done: make(chan struct{})}
	go l.run(ctx)
	return l
}

// Write gets one complete line per call from the handler.
func (l *Loki) Write(line []byte) (int, error) {
	if !bytes.Contains(line, []byte(`"msg":"audit"`)) {
		return len(line), nil
	}
	select {
	case l.lines <- [2]string{strconv.FormatInt(time.Now().UnixNano(), 10), string(bytes.TrimSpace(line))}:
	default:
		l.log.Error("audit event not delivered: the queue is full")
	}
	return len(line), nil
}

// Close tries once to deliver what is left and returns at the latest with ctx.
func (l *Loki) Close(ctx context.Context) {
	l.stop()
	select {
	case <-l.done:
	case <-ctx.Done():
		l.log.Error("audit events not delivered before the stop", "queued", len(l.lines))
	}
}

func (l *Loki) run(ctx context.Context) {
	defer close(l.done)
	for {
		select {
		case line := <-l.lines:
			l.deliver(ctx, l.batch(line))
		case <-ctx.Done():
			for len(l.lines) > 0 {
				l.deliver(ctx, l.batch(<-l.lines))
			}
			return
		}
	}
}

func (l *Loki) batch(first [2]string) [][2]string {
	lines := [][2]string{first}
	for len(l.lines) > 0 && len(lines) < batchSize {
		lines = append(lines, <-l.lines)
	}
	return lines
}

// deliver repeats a failed push until it succeeds or Forge stops. Only a push that Loki calls invalid is given up.
func (l *Loki) deliver(ctx context.Context, lines [][2]string) {
	for delay := time.Second; ; delay = min(2*delay, maxDelay) {
		last := ctx.Err() != nil
		status, err := l.push(lines)
		if err == nil {
			return
		}
		last = last || status == http.StatusBadRequest
		l.log.Error("audit delivery failed", "events", len(lines), "retry", !last, "error", err)
		if last {
			return
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
		}
	}
}

func (l *Loki) push(lines [][2]string) (int, error) {
	body, err := json.Marshal(map[string]any{"streams": []any{
		map[string]any{"stream": map[string]string{"service_name": "forge"}, "values": lines},
	}})
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), pushTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, l.endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.SetBasicAuth(l.user, l.token)
	response, err := l.client.Do(request)
	if err != nil {
		return 0, err
	}
	_ = response.Body.Close()
	if response.StatusCode/100 != 2 {
		return response.StatusCode, fmt.Errorf("loki answered %d", response.StatusCode)
	}
	return response.StatusCode, nil
}
