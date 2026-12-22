package rpc

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

func TestServeAnswersAuthorizedPeersOnly(t *testing.T) {
	expected := protocol.Status{BootID: uuid.New()}
	for name, verdict := range map[string]error{"authorized": nil, "rejected": errors.New("unknown container")} {
		t.Run(name, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "s")
			l, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- Serve(ctx, l, func(net.Conn) error { return verdict }, expected, socket+".json", func() bool { return false })
			}()
			got, err := protocol.Observe(ctx, socket)
			if verdict == nil && (err != nil || got != expected) {
				t.Fatalf("status %+v: %v", got, err)
			}
			if verdict != nil && err == nil {
				t.Fatal("answered a rejected peer")
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
