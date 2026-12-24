package main

import (
	"io"
	"strings"
	"testing"
)

func TestUpdateCommandArguments(t *testing.T) {
	const image = "ghcr.io/sphr2k/platform/kairos-k3s@sha256:"
	// Valid arguments reach the update code, which refuses to run outside a managed Kairos host.
	const reached = "inconsistent or incomplete Kairos update state"
	for args, want := range map[string]string{
		"server-update tick":                reached,
		"server-update initialize " + image: reached,
		"server-update initialize":          "only initialize requires the installed approved image",
		"server-update tick " + image:       "only initialize requires the installed approved image",
		"server-update":                     "accepts between 1 and 2 arg(s)",
		"edge-update":                       reached,
		"edge-update scheduled":             "unknown command",
		"verify-update":                     "accepts 1 arg(s)",
		"verify-update " + image + "latest": reached,
	} {
		cmd := updateCommands()
		cmd.SetArgs(strings.Fields(args))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		if err := cmd.ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", args, err, want)
		}
	}
}
