package router

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/platform/internal/inventory"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
	"github.com/sphr2k/platform/projects/platform/internal/secretref"
)

const psk = "0123456789abcdefghijABCD"

var (
	reference = secretref.Value{Ref: secretref.Ref{Provider: "example", Key: "PSK"}}
	providers = secretref.Providers{"example": {Type: "doppler", Project: "example", Config: "prd"}}
	declared  = inventory.Router{Address: "192.0.2.1", User: "root", Password: reference, VPN: map[string]inventory.VPN{"travel": {
		Hostname: "vpn.example.com", ClientID: "travel@example.com", ClientPool: "198.51.100.10-198.51.100.19",
		Networks: []string{"192.0.2.0/24"}, PSK: reference,
	}}}
)

// script prints rows the way the router does, with one foreign entry in each table.
func script(entries []row, on string) string {
	out := "# Script (10.92.0473 / 14.10.2026) (0x01)\n\nlang English\nflash No\n"
	for _, table := range tables {
		columns := []string{"Name"}
		for _, r := range entries {
			if r.table == table && len(columns) == 1 {
				for _, c := range r.cells {
					columns = append(columns, c.column)
				}
			}
		}
		out += "\ncd " + table + " \ndel *\ntab  " + strings.Join(columns, "    ") + "\n"
		out += `add  "DEFAULT"` + strings.Repeat(`   ""`, len(columns)-1) + "\n"
		for _, r := range entries {
			if r.table == table {
				out += fmt.Sprintf("add  %q", r.name)
				for _, c := range r.cells {
					out += fmt.Sprintf("    %q", c.value)
				}
				out += "\n"
			}
		}
		out += "cd /\n"
	}
	return out + "set " + operating + " " + on + "\nflash Yes\n\n# done\nexit\n"
}

func plan(t *testing.T, router inventory.Router, current string, environment map[string]string) (*resource.Plan, []string) {
	t.Helper()
	parsed, err := parse(current)
	if err != nil {
		t.Fatal(err)
	}
	var commands []string
	run := func(_ context.Context, command string) (string, error) {
		commands = append(commands, command)
		return "", nil
	}
	lookup := func(key string) (string, bool) { value, ok := environment[key]; return value, ok }
	var result resource.Plan
	if err := compare(router, providers, lookup, parsed, run, &result); err != nil {
		t.Fatal(err)
	}
	if len(commands) != 0 {
		t.Fatal("planning changed the router")
	}
	for _, step := range result.Steps {
		if err := step.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Contains(fmt.Sprint(result.Changes, result.Notes, result.Needs), psk) {
		t.Error("the plan shows the key")
	}
	return &result, commands
}

func desired(t *testing.T) []row {
	t.Helper()
	result, err := rows(declared, "travel", psk)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestCreateOnAnEmptyRouter(t *testing.T) {
	_, commands := plan(t, declared, script(nil, "no"), map[string]string{"PSK": psk})
	if len(commands) != 5 || commands[4] != "set /Setup/VPN/Operating yes" {
		t.Fatalf("commands: %q", commands)
	}
	if want := `add /Setup/VPN/IKEv2/IKE-CFG/IPv4/TRAVEL {Start-Address-Pool} "198.51.100.10" {End-Address-Pool} "198.51.100.19" {Primary-DNS} "192.0.2.1"`; commands[0] != want {
		t.Errorf("got %s", commands[0])
	}
}

func TestNothingToDo(t *testing.T) {
	for name, environment := range map[string]map[string]string{"with key": {"PSK": psk}, "without key": nil} {
		if result, _ := plan(t, declared, script(desired(t), "yes"), environment); len(result.Changes) != 0 || len(result.Needs) != 0 {
			t.Errorf("%s: %+v", name, result.Changes)
		}
	}
}

func TestChangeOnlyWhatDiffers(t *testing.T) {
	entries := desired(t)
	entries[2].cells[3].value = "an older key"
	entries[3].cells[10].value = "by hand"
	_, commands := plan(t, declared, script(entries, "yes"), map[string]string{"PSK": psk})
	want := []string{
		`set /Setup/VPN/IKEv2/Auth/Parameter/TRAVEL {Local-Password} "` + psk + `"`,
		`set /Setup/VPN/IKEv2/Peers/TRAVEL {Comment} "Managed by platformctl"`,
	}
	if !slices.Equal(commands, want) {
		t.Errorf("commands: %q", commands)
	}
}

func TestDeleteOnlyOwnAccesses(t *testing.T) {
	without := declared
	without.VPN = nil
	entries := desired(t)
	foreign := row{peers, "OFFICE", slices.Clone(entries[3].cells)}
	foreign.cells[10].value = "by hand"
	_, commands := plan(t, without, script(append(entries, foreign), "yes"), nil)
	want := []string{"del " + peers + "/TRAVEL", "del " + identities + "/TRAVEL", "del " + rules + "/TRAVEL", "del " + pools + "/TRAVEL"}
	if !slices.Equal(commands, want) {
		t.Errorf("commands: %q", commands)
	}
}

func TestMissingKeyIsNamed(t *testing.T) {
	if result, _ := plan(t, declared, script(nil, "yes"), nil); !slices.Equal(result.Needs, []string{"PSK"}) {
		t.Errorf("needs: %q", result.Needs)
	}
}
