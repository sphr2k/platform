package rpc

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

func TestPeerAuthorization(t *testing.T) {
	if os.Getuid() == 0 || os.Getgid() == 0 {
		t.Skip("requires non-root peer")
	}
	socket := filepath.Join(t.TempDir(), "agent.sock")
	expected := protocol.Status{BootID: uuid.New()}
	for _, test := range []struct {
		uid, gid int
		code     int
	}{
		{os.Getuid(), os.Getgid(), 200}, {os.Getuid() + 1, os.Getgid(), 403}, {os.Getuid(), os.Getgid() + 1, 403},
	} {
		l, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		done := make(chan error, 1)
		go func() {
			done <- Serve(ctx, l, uint32(test.uid), uint32(test.gid), expected, socket+".json", func() bool { return false })
		}()
		if _, err := protocol.Observe(ctx, socket); err == nil {
			cancel()
			t.Fatal("trusted a non-root server")
		}
		client := http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socket)
		}}}
		res, err := client.Get("http://agent" + protocol.StatusPath)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		var got protocol.Status
		if res.StatusCode == 200 {
			err = json.NewDecoder(res.Body).Decode(&got)
		}
		res.Body.Close()
		cancel()
		if err != nil || res.StatusCode != test.code || (test.code == 200 && got != expected) {
			t.Fatalf("unexpected status %d: %v", res.StatusCode, err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}
