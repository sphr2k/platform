package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
	"io"
	"log/syslog"
	"os"
	"regexp"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
)

const policyPath = "/var/lib/rancher/platform-agent/imageguard.json"

var containerID = regexp.MustCompile("^[0-9a-f]{64}$")

func hookID(input io.Reader) (string, error) {
	var state struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(input, 1<<20)).Decode(&state); err != nil || !containerID.MatchString(state.ID) || state.Status != "creating" {
		return "", errors.New("invalid OCI createRuntime state")
	}
	return state.ID, nil
}

func startHook() error {
	snapshot, err := imageguard.Load(policyPath)
	if err != nil {
		return fmt.Errorf("no valid ImageGuard snapshot: %w", err)
	}
	id, err := hookID(os.Stdin)
	if err == nil {
		err = inspectWithPolicy(id, snapshot, io.Discard)
	}
	result := "allowed"
	if err != nil {
		result = "verification-failed"
		// Keep only bounded, non-secret context from this boot.
		_ = os.WriteFile(protocol.LastFailure, []byte(fmt.Sprintf("%s container=%s generation=%d verification-failed", time.Now().UTC().Format(time.RFC3339), id, snapshot.Generation)), 0600)
	}
	if writer, e := syslog.New(syslog.LOG_NOTICE|syslog.LOG_DAEMON, "imageguard"); e == nil {
		_ = writer.Notice(fmt.Sprintf("container=%s mode=%s policy=%s result=%s", id, snapshot.Spec.Mode, snapshot.Digest, result))
		_ = writer.Close()
	}
	if snapshot.Spec.Mode == "audit" {
		return nil
	}
	return err
}
