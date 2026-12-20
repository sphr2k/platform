// Package protocol defines the local host observation contract.
package protocol

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"syscall"
	"time"

	"github.com/google/uuid"
)

const Socket = "/run/platform-agent/agent.sock"
const StatusPath = "/v1/status"

type Status struct {
	BootID uuid.UUID `json:"bootID"`
}

func Peer(c net.Conn) (*syscall.Ucred, error) {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return nil, fmt.Errorf("expected Unix connection")
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *syscall.Ucred
	var inner error
	err = raw.Control(func(fd uintptr) {
		cred, inner = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil {
		return nil, err
	}
	return cred, inner
}

func Observe(ctx context.Context, socket string) (Status, error) {
	return observe(ctx, socket, 0)
}

func observe(ctx context.Context, socket string, uid uint32) (Status, error) {
	var status Status
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		c, err := new(net.Dialer).DialContext(ctx, "unix", socket)
		if err != nil {
			return nil, err
		}
		peer, err := Peer(c)
		if err != nil || peer.Uid != uid {
			_ = c.Close()
			return nil, fmt.Errorf("unexpected agent identity")
		}
		return c, nil
	}}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://agent"+StatusPath, nil)
	if err != nil {
		return status, err
	}
	res, err := transport.RoundTrip(req)
	if err != nil {
		return status, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return status, fmt.Errorf("agent status: %s", res.Status)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	if err != nil {
		return status, err
	}
	if len(data) > 4096 || json.Unmarshal(data, &status) != nil || status.BootID == uuid.Nil {
		return Status{}, fmt.Errorf("invalid agent observation")
	}
	return status, nil
}
