package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"
)

const (
	agentRepository = "ghcr.io/sphr2k/platform/platform-agent"
	agentFile       = "/ko-app/platform-agent"
	// SELinux lets containers use the files next to the socket, but systemd may
	// not execute those. A reboot clears the directory.
	agentDir = "/run/platform-agent/bin"
	// The next start runs this file once.
	nextAgent   = agentDir + "/next"
	activeAgent = agentDir + "/active"
)

// startNext replaces this process with an installed agent, if there is one. The
// rename consumes the file, so a start after a crash stays on the image's agent.
func startNext() error {
	if err := os.Rename(nextAgent, activeAgent); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return syscall.Exec(activeAgent, os.Args, os.Environ())
}

// install stores the agent from the image of the given container for the next
// start. It reports false if that agent is already running. Unlike the hook it
// rejects failures and unsigned exceptions in audit mode too.
func install(ctx context.Context, id string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	snapshot, err := k3s.Policy()
	if err != nil {
		return false, err
	}
	img, err := containerd.Resolve(ctx, id)
	if err != nil {
		return false, err
	}
	if img.Repository != agentRepository {
		return false, fmt.Errorf("%s is not the agent image", img.Repository)
	}
	decision, err := k3s.Check(ctx, snapshot, img)
	if err != nil {
		return false, fmt.Errorf("verify %s: %w", img.Digest, err)
	}
	if decision != "verified" {
		return false, fmt.Errorf("verify %s: %s is not a valid signature", img.Digest, decision)
	}

	// The unit creates the directory. Older units do not.
	if err := os.MkdirAll(agentDir, 0755); err != nil {
		return false, err
	}
	const partial = nextAgent + ".partial"
	defer os.Remove(partial)
	f, err := os.OpenFile(partial, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0700)
	if err != nil {
		return false, err
	}
	hash := sha256.New()
	err = containerd.Extract(ctx, img, agentFile, io.MultiWriter(f, hash))
	if err = errors.Join(err, f.Close()); err != nil {
		return false, err
	}
	// The agent of the Kairos image does not know its image digest, so compare files.
	running, err := runningHash()
	if err != nil {
		return false, err
	}
	if bytes.Equal(running, hash.Sum(nil)) {
		return false, nil
	}
	return true, os.Rename(partial, nextAgent)
}

func runningHash() ([]byte, error) {
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return nil, err
	}
	return hash.Sum(nil), nil
}
