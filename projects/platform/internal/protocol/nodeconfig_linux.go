package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// NodeConfigPath takes all files that the host should have.
const NodeConfigPath = "/v1/node-config"

// NodeConfigTimeout leaves time to restart a slow unit such as k3s.
const NodeConfigTimeout = 5 * time.Minute

// NodeConfigFile is a file on the host and the unit to restart when it changes.
type NodeConfigFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Restart string `json:"restart,omitempty"`
}

// NodeConfigFailure says why a file is not in effect.
type NodeConfigFailure struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

// ApplyNodeConfig makes files the complete configuration of the host. It
// returns the files that failed. The others are in effect.
func ApplyNodeConfig(ctx context.Context, socket string, files []NodeConfigFile) ([]NodeConfigFailure, error) {
	data, err := json.Marshal(files)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, NodeConfigTimeout+10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://agent"+NodeConfigPath, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	res, err := dial(socket).RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("agent unreachable: %w", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, errors.New("this agent version does not support NodeConfigPolicy")
	default:
		return nil, fmt.Errorf("agent: %s", bytes.TrimSpace(body))
	}
	var failures []NodeConfigFailure
	return failures, json.Unmarshal(body, &failures)
}
