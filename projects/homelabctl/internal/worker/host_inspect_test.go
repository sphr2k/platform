package worker

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

type miseWarningHost struct{}

func (miseWarningHost) Read(context.Context, string) ([]byte, error) { return nil, os.ErrNotExist }
func (miseWarningHost) Run(_ context.Context, name string, args ...string) (string, error) {
	if name == "env" && len(args) > 0 && args[0] == "mise" {
		return "mise WARN mise version 2026.10.10 available\n2026.10.4 linux-x64 (2026-10-07)\n", nil
	}
	return "", &exec.Error{Name: name, Err: os.ErrNotExist}
}
func TestInspectionIgnoresMiseUpdateWarning(t *testing.T) {
	info, err := inspectHost(context.Background(), miseWarningHost{}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Versions["mise"]; got != "2026.10.4" {
		t.Fatalf("installed mise=%q, update notice is not installed version", got)
	}
}

type fabrikBootstrapHost struct{ commands []string }

func (*fabrikBootstrapHost) Read(context.Context, string) ([]byte, error) { return nil, os.ErrNotExist }
func (h *fabrikBootstrapHost) Run(_ context.Context, name string, args ...string) (string, error) {
	h.commands = append(h.commands, name+" "+strings.Join(args, " "))
	if name == "env" && len(args) == 2 && args[0] == "/usr/local/bin/fabrik" {
		return "fabrik 0.89.0", nil
	}
	if name == "env" && len(args) == 2 && args[0] == "fabrik" {
		return "fabrik 0.120.0", nil
	}
	return "", &exec.Error{Name: name, Err: os.ErrNotExist}
}

func TestInspectionAndPlanDistinguishFabrikBootstrapCLI(t *testing.T) {
	host := &fabrikBootstrapHost{}
	info, err := inspectHost(context.Background(), host, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Versions[componentFabrik]; got != "0.89.0" {
		t.Fatalf("bootstrap version = %q", got)
	}
	changes := versionChanges(info.Versions, map[string]string{componentFabrik: "0.105.0"})
	if len(changes) != 1 || changes[0] != "Fabrik bootstrap CLI (not dataplane): 0.89.0 -> 0.105.0" {
		t.Fatalf("changes = %v", changes)
	}
	for _, cmd := range host.commands {
		if strings.Contains(cmd, "/var/lib/fabrik/bin/") || strings.Contains(cmd, "fabrik-dataplane") {
			t.Fatalf("inspected running dataplane: %s", cmd)
		}
	}
}
