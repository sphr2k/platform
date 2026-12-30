package rpc

import (
	"bytes"
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sphr2k/platform/projects/platform/internal/agent/peer"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

var expected = protocol.Status{BootID: uuid.New()}

// serve starts an agent that sees every connection as coming from c.
func serve(t *testing.T, c peer.Container, install func(context.Context, string) (bool, error)) (string, context.CancelFunc, <-chan error) {
	t.Helper()
	return serveAt(t, filepath.Join(t.TempDir(), "s"), c, install)
}

func serveAt(t *testing.T, socket string, c peer.Container, install func(context.Context, string) (bool, error)) (string, context.CancelFunc, <-chan error) {
	t.Helper()
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	identify := func(net.Conn) (peer.Caller, error) {
		if c == (peer.Container{}) {
			return peer.Caller{}, errors.New("unknown container")
		}
		return peer.Caller{ID: "id", Container: c}, nil
	}
	configure := func(_ context.Context, files []protocol.NodeConfigFile) ([]protocol.NodeConfigFailure, error) {
		return []protocol.NodeConfigFailure{{Path: files[0].Path, Message: "test"}}, nil
	}
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, l, identify, install, configure, expected, socket+".json", func() bool { return false })
	}()
	return socket, cancel, done
}

func TestEndpointsHaveOneCaller(t *testing.T) {
	for name, c := range map[string]peer.Container{"operator": peer.Operator, "installer": peer.Installer, "unknown": {}} {
		t.Run(name, func(t *testing.T) {
			asked := false
			socket, cancel, done := serve(t, c, func(context.Context, string) (bool, error) {
				asked = true
				return false, errors.New("rejected by test")
			})
			got, err := protocol.Observe(t.Context(), socket)
			if (err == nil && got == expected) != (c == peer.Operator) {
				t.Fatalf("status %+v: %v", got, err)
			}
			failures, err := protocol.ApplyNodeConfig(t.Context(), socket, []protocol.NodeConfigFile{{Path: "/run/a"}})
			if (err == nil && len(failures) == 1 && failures[0].Path == "/run/a") != (c == peer.Operator) {
				t.Fatalf("node config %v: %v", failures, err)
			}
			if err := protocol.Install(t.Context(), socket, new(bytes.Buffer)); err == nil || asked != (c == peer.Installer) {
				t.Fatalf("install reached %v: %v", asked, err)
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestInstallEndsServe(t *testing.T) {
	socket, _, done := serve(t, peer.Installer, func(_ context.Context, id string) (bool, error) { return id == "id", nil })
	var out bytes.Buffer
	if err := protocol.Install(t.Context(), socket, &out); err != nil || out.String() != "installing\n" {
		t.Fatalf("%q, %v", out.String(), err)
	}
	if err := <-done; !errors.Is(err, ErrInstalled) {
		t.Fatal(err)
	}
}

func TestCurrentInstallerStaysConnected(t *testing.T) {
	socket, cancel, done := serve(t, peer.Installer, func(context.Context, string) (bool, error) { return false, nil })
	var out strings.Builder
	closed := make(chan error, 1)
	go func() { closed <- protocol.Install(t.Context(), socket, &out) }()
	select {
	case err := <-closed:
		t.Fatalf("connection closed early: %v", err)
	case <-time.After(6 * time.Second): // Longer than the timeout of the other endpoints.
	}
	cancel()
	if err := <-closed; err == nil || out.String() != "current\n" {
		t.Fatalf("%q, %v", out.String(), err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestInstallerFollowsUpdate(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	socket, _, done := serve(t, peer.Installer, func(context.Context, string) (bool, error) { return true, nil })
	current := make(chan struct{})
	var out bytes.Buffer
	exited := make(chan error, 1)
	go func() { exited <- protocol.RunInstaller(ctx, socket, notifyCurrent{&out, current}) }()
	if err := <-done; !errors.Is(err, ErrInstalled) {
		t.Fatal(err)
	}
	_, cancel, next := serveAt(t, socket, peer.Installer, func(context.Context, string) (bool, error) {
		return false, nil
	})
	select {
	case <-current:
	case err := <-exited:
		t.Fatalf("installer exited during update: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// A later disconnect without another handoff must still fail.
	cancel()
	if err := <-exited; err == nil || out.String() != "installing\ncurrent\n" {
		t.Fatalf("%q, %v", out.String(), err)
	}
	if err := <-next; err != nil {
		t.Fatal(err)
	}
}

type notifyCurrent struct {
	out   *bytes.Buffer
	ready chan struct{}
}

func (w notifyCurrent) Write(p []byte) (int, error) {
	n, err := w.out.Write(p)
	if string(p) == "current\n" {
		close(w.ready)
	}
	return n, err
}
