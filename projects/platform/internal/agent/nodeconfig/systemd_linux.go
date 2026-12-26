package nodeconfig

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	systemd "github.com/coreos/go-systemd/v22/dbus"
	"github.com/godbus/dbus/v5"
	"github.com/google/uuid"
	"github.com/u-root/u-root/pkg/kmodule"

	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

// Command is the argument that makes platform-agent run Main.
const Command = "node-config"

// unit is transient. Its name keeps two runs apart and names them in the journal.
const unit = "platform-node-config.service"

func local() Host {
	return Host{
		State:      "/run/platform-agent/node-config.json",
		Run:        "/run",
		Sysctls:    "/proc/sys",
		Modules:    "/sys/module",
		LoadModule: func(name string) error { return kmodule.Probe(name, "") },
		Systemd:    manager{},
	}
}

// answer is what the transient unit reports to the agent.
type answer struct {
	Failures []protocol.NodeConfigFailure `json:"failures"`
	Error    string                       `json:"error,omitempty"`
}

// Main applies the request on in with full root rights and writes the answer to
// the file at path.
func Main(ctx context.Context, in io.Reader, path string) error {
	var req Request
	var result answer
	err := json.NewDecoder(in).Decode(&req)
	if err == nil {
		result.Failures, err = local().Apply(ctx, req)
	}
	if err != nil {
		result.Error = err.Error()
	}
	for _, f := range result.Failures {
		fmt.Fprintf(os.Stderr, "%s: %s\n", f.Path, f.Message)
	}
	data, encodeErr := json.Marshal(result)
	if encodeErr != nil {
		return errors.Join(err, encodeErr)
	}
	// The agent waits for the file, so it must appear complete.
	partial := path + ".partial"
	if writeErr := os.WriteFile(partial, data, 0600); writeErr != nil {
		return errors.Join(err, writeErr)
	}
	return errors.Join(err, os.Rename(partial, path))
}

// Run applies the request outside the sandbox of the agent. Like systemd-run it
// starts this binary in a transient unit, but only if the host differs. It passes
// no file descriptors, because SELinux keeps the D-Bus broker from reading them.
func Run(ctx context.Context, req Request) ([]protocol.NodeConfigFailure, error) {
	if local().Settled(req) {
		return nil, nil
	}
	data, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	conn, err := systemd.NewSystemConnectionContext(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	path := "/run/platform-agent/node-config-" + uuid.NewString() + ".json"
	defer os.Remove(path)
	property := func(name string, value any) systemd.Property {
		return systemd.Property{Name: name, Value: dbus.MakeVariant(value)}
	}
	properties := []systemd.Property{
		systemd.PropDescription("Apply node configuration"),
		systemd.PropType("exec"),
		systemd.PropExecStart([]string{exe, Command, path}, false),
		property("CollectMode", "inactive-or-failed"),
		property("RuntimeMaxUSec", uint64(protocol.NodeConfigTimeout/time.Microsecond)),
		property("StandardInput", "data"),
		property("StandardInputData", data),
		property("StandardOutput", "journal"),
		property("StandardError", "journal"),
	}
	ctx, cancel := context.WithTimeout(ctx, protocol.NodeConfigTimeout)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	started := make(chan string, 1)
	for {
		_, err = conn.StartTransientUnitContext(ctx, unit, "fail", properties, started)
		// The previous run has answered, but systemd may not have removed it yet.
		if e := (dbus.Error{}); !errors.As(err, &e) || e.Name != "org.freedesktop.systemd1.UnitExists" {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-tick.C:
		}
	}
	if err != nil {
		return nil, fmt.Errorf("start %s: %w", unit, err)
	}
	for {
		data, err := os.ReadFile(path)
		if err == nil {
			var result answer
			if err := json.Unmarshal(data, &result); err != nil {
				return nil, err
			}
			if result.Error != "" {
				return nil, errors.New(result.Error)
			}
			return result.Failures, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%s gave no answer, see its journal: %w", unit, ctx.Err())
		case result := <-started:
			if result != "done" {
				return nil, fmt.Errorf("%s did not start (%s), see its journal", unit, result)
			}
		case <-tick.C:
		}
	}
}

// manager talks to systemd over the system bus.
type manager struct{}

func with(ctx context.Context, call func(*systemd.Conn) error) error {
	conn, err := systemd.NewSystemConnectionContext(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return call(conn)
}

func (manager) Reload(ctx context.Context) error {
	return with(ctx, func(c *systemd.Conn) error { return c.ReloadContext(ctx) })
}

// Reexecute uses the bus directly because go-systemd lacks this method.
func (manager) Reexecute(ctx context.Context) error {
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return err
	}
	defer conn.Close()
	err = conn.Object("org.freedesktop.systemd1", "/org/freedesktop/systemd1").
		CallWithContext(ctx, "org.freedesktop.systemd1.Manager.Reexecute", 0).Err
	// systemd leaves the bus instead of answering.
	if e := (dbus.Error{}); err != nil && (!errors.As(err, &e) || e.Name != "org.freedesktop.DBus.Error.NoReply") {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		err := with(ctx, func(c *systemd.Conn) error {
			_, err := c.GetManagerProperty("Version")
			return err
		})
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("systemd did not return: %w", err)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (manager) Restart(ctx context.Context, unit string) error {
	return with(ctx, func(c *systemd.Conn) error {
		done := make(chan string, 1)
		if _, err := c.RestartUnitContext(ctx, unit, "replace", done); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case result := <-done:
			if result != "done" {
				return fmt.Errorf("the job ended as %s", result)
			}
			return nil
		}
	})
}

func (manager) Active(ctx context.Context, unit string) (bool, error) {
	active := false
	err := with(ctx, func(c *systemd.Conn) error {
		p, err := c.GetUnitPropertyContext(ctx, unit, "ActiveState")
		if err != nil {
			return err
		}
		active = p.Value.Value() == "active"
		return nil
	})
	return active, err
}
