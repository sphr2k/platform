// Package protocol defines the local host observation contract.
package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

// InstallPath asks the agent to install itself from the caller's image.
const InstallPath = "/v1/agent/install"

const LastFailure = "/run/platform-agent/imageguard-failure"

type Status struct {
	Kairos    string              `json:"kairos,omitempty"`
	Version   string              `json:"version,omitempty"`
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

// Install asks for an update and copies the answer to out. It returns when the
// agent rejects the request or closes the connection, which is always an error.
func Install(ctx context.Context, socket string, out io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://agent"+InstallPath, nil)
	if err != nil {
		return err
	}
	res, err := dial(socket).RoundTrip(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		reason, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return fmt.Errorf("agent install: %s: %s", res.Status, bytes.TrimSpace(reason))
	}
	_, err = io.Copy(out, res.Body)
	return errors.Join(errors.New("agent closed the connection"), err)
}

func dial(socket string) *http.Transport {
	return &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}}
}

// exchange trusts the server because only host root can create the socket in
// its root-owned runtime directory, which the operator mounts read-only. Peer
// credentials cannot show this: in a user namespace host root is unmapped.
func exchange(ctx context.Context, socket, method, path string, body io.Reader) (Status, error) {
	var status Status
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://agent"+path, body)
	if err != nil {
		return status, err
	}
	res, err := dial(socket).RoundTrip(req)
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
