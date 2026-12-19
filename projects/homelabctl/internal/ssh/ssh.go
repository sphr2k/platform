// Package ssh maps operator host configuration to Rig and interprets cloud-init and host facts.
package ssh

import (
	"context"

	"fmt"
	rig "github.com/k0sproject/rig/v2"
	"strings"
	"time"
)

// Command is a recorded SSH invocation used by tests.
type Command struct {
	Host    string
	User    string
	Command string
	Wait    bool
}

// Client uses Rig for bounded SSH commands with an explicit host-key policy.
type Client struct {
	Port          int
	User          string
	PrivateKey    []byte
	PublicKey     string
	KnownHosts    string
	IgnoreHostKey bool
	AgentOnly     bool
	DialTimeout   time.Duration
	// open is a test seam for the Rig connection, not a second transport.
	open func(context.Context, string, string) (*rig.Client, func(), error)
}

// Reachable checks that SSH accepts a connection and `true` succeeds.
func (c *Client) Reachable(ctx context.Context, host, user string, timeout time.Duration) error {
	_, err := c.run(ctx, host, user, "true", timeout)
	return err
}

// WaitCloudInit runs `cloud-init status --wait`.
func (c *Client) WaitCloudInit(ctx context.Context, host, user string, timeout time.Duration) error {
	out, err := c.run(ctx, host, user, "cloud-init status --wait", timeout)
	status := ParseCloudInitStatus(string(out))
	if cloudInitFinished(status) {
		return nil
	}
	if err != nil {
		return err
	}
	if strings.Contains(strings.ToLower(status), "error") {
		return fmt.Errorf("cloud-init reported %s", status)
	}
	return nil
}

// CloudInitState runs `cloud-init status` without waiting.
// Non-zero exit is normal: 2 means running or "degraded done".
func (c *Client) CloudInitState(ctx context.Context, host, user string, timeout time.Duration) (string, error) {
	out, err := c.run(ctx, host, user, "cloud-init status", timeout)
	text := strings.TrimSpace(string(out))
	if parsed := ParseCloudInitStatus(text); parsed != "" {
		return parsed, nil
	}
	if err != nil {
		return "", err
	}
	return text, nil
}

// HostFacts is a compact host snapshot collected over SSH.
type HostFacts struct {
	UptimeSeconds   int    `json:"uptimeSeconds,omitempty"`
	Load            string `json:"load,omitempty"`
	Kernel          string `json:"kernel,omitempty"`
	RebootRequired  bool   `json:"rebootRequired"`
	DiskUsedPercent int    `json:"diskUsedPercent,omitempty"`
	DiskAvail       string `json:"diskAvail,omitempty"`
}

const hostFactsCommand = `sh -c 'printf "uptime_s=%s\n" "$(cut -d. -f1 /proc/uptime 2>/dev/null)"; printf "load=%s\n" "$(cut -d" " -f1-3 /proc/loadavg 2>/dev/null)"; printf "kernel=%s\n" "$(uname -r)"; if [ -f /var/run/reboot-required ]; then echo reboot=yes; else echo reboot=no; fi; df -hP / 2>/dev/null | awk "NR==2 {print \"disk_used=\" \$5; print \"disk_avail=\" \$4}"'`

// HostFacts collects uptime, load, kernel, reboot-required, and root disk.
func (c *Client) HostFacts(ctx context.Context, host, user string, timeout time.Duration) (HostFacts, error) {
	out, err := c.run(ctx, host, user, hostFactsCommand, timeout)
	facts := ParseHostFacts(string(out))
	if err != nil && facts == (HostFacts{}) {
		return HostFacts{}, err
	}
	return facts, nil
}

// ParseHostFacts reads key=value lines from a host probe script.
func ParseHostFacts(raw string) HostFacts {
	var facts HostFacts
	for _, line := range strings.Split(raw, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || value == "" {
			continue
		}
		switch key {
		case "uptime_s":
			fmt.Sscanf(value, "%d", &facts.UptimeSeconds)
		case "load":
			facts.Load = strings.ReplaceAll(value, ",", " ")
		case "kernel":
			facts.Kernel = value
		case "reboot":
			facts.RebootRequired = value == "yes" || value == "true" || value == "1"
		case "disk_used":
			fmt.Sscanf(strings.TrimSuffix(value, "%"), "%d", &facts.DiskUsedPercent)
		case "disk_avail":
			facts.DiskAvail = value
		}
	}
	return facts
}

// ParseCloudInitStatus extracts a short status from cloud-init status output.
func ParseCloudInitStatus(raw string) string {
	extended := fieldAfter(raw, "extended_status:")
	if extended != "" {
		return extended
	}
	return fieldAfter(raw, "status:")
}

func cloudInitFinished(status string) bool {
	s := strings.ToLower(strings.TrimSpace(status))
	return s == "done" || s == "disabled" || s == "not started" || strings.Contains(s, "done")
}

func fieldAfter(raw, key string) string {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, key); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

// Recorder is a test double that records commands and returns scripted output.
type Recorder struct {
	Commands []Command
	ReachErr error
	WaitErr  error
	State    string
	StateErr error
	Output   map[string]string
	Facts    HostFacts
	FactsErr error
}

func (r *Recorder) Reachable(ctx context.Context, host, user string, timeout time.Duration) error {
	r.Commands = append(r.Commands, Command{Host: host, User: user, Command: "true"})
	return r.ReachErr
}

func (r *Recorder) WaitCloudInit(ctx context.Context, host, user string, timeout time.Duration) error {
	r.Commands = append(r.Commands, Command{Host: host, User: user, Command: "cloud-init status --wait", Wait: true})
	return r.WaitErr
}

func (r *Recorder) CloudInitState(ctx context.Context, host, user string, timeout time.Duration) (string, error) {
	r.Commands = append(r.Commands, Command{Host: host, User: user, Command: "cloud-init status"})
	return r.State, r.StateErr
}

func (r *Recorder) HostFacts(ctx context.Context, host, user string, timeout time.Duration) (HostFacts, error) {
	r.Commands = append(r.Commands, Command{Host: host, User: user, Command: hostFactsCommand})
	return r.Facts, r.FactsErr
}
