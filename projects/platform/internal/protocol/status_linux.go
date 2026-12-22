// Package protocol defines the local host observation contract.
package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/google/uuid"
)

const Socket = "/run/platform-agent/agent.sock"
const StatusPath = "/v1/status"

const PolicyPath = "/v1/imageguard/audit"

const LastFailure = "/run/platform-agent/imageguard-failure"

type Status struct {
	Mode      string              `json:"mode,omitempty"`
	Connected bool                `json:"connected,omitempty"`
	Failure   string              `json:"failure,omitempty"`
	Cached    imageguard.Revision `json:"cachedImageGuard,omitzero"`
	BootID    uuid.UUID           `json:"bootID"`
}

func Observe(ctx context.Context, socket string) (Status, error) {
	return exchange(ctx, socket, http.MethodGet, StatusPath, nil)
}
func CachePolicy(ctx context.Context, s imageguard.Snapshot) (Status, error) {
	data, err := json.Marshal(s)
	if err != nil {
		return Status{}, err
	}
	return exchange(ctx, Socket, http.MethodPut, PolicyPath, bytes.NewReader(data))
}

// exchange trusts the server because only host root can create the socket in
// its root-owned runtime directory, which the operator mounts read-only. Peer
// credentials cannot show this: in a user namespace host root is unmapped.
func exchange(ctx context.Context, socket, method, path string, body io.Reader) (Status, error) {
	var status Status
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://agent"+path, body)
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
