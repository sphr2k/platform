package host

import (
	"context"
	"encoding/base64"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/platform/internal/resource"
)

// fake is a machine that keeps files in memory.
type fake struct {
	t       *testing.T
	facts   map[string]string
	files   map[string][]byte
	secrets []string
	// answers maps the start of a command to its output.
	answers map[string]string
	writes  []string
	// scripts has the last command that wrote a file.
	scripts map[string]string
}

var destination = regexp.MustCompile(`(?m)^dst=(.+)$`)
var paths = regexp.MustCompile(`^for f in ([^;]+); do`)

func (f *fake) run(_ context.Context, command string, input []byte) (string, error) {
	for _, secret := range f.secrets {
		if strings.Contains(command, secret) {
			f.t.Fatal("secret on the command line")
		}
	}
	for _, forbidden := range []string{"'", "restart k3s", "systemctl reboot"} {
		if strings.Contains(command, forbidden) && command != factsScript {
			f.t.Fatalf("command contains %q: %s", forbidden, command)
		}
	}
	if command == factsScript {
		var out strings.Builder
		for heading, text := range f.facts {
			out.WriteString("@@ " + heading + "\n" + text + "\n")
		}
		return out.String(), nil
	}
	if match := destination.FindStringSubmatch(command); match != nil {
		f.files[match[1]] = input
		f.writes = append(f.writes, match[1])
		if f.scripts == nil {
			f.scripts = map[string]string{}
		}
		f.scripts[match[1]] = command
		return "", nil
	}
	if match := paths.FindStringSubmatch(command); match != nil {
		var out strings.Builder
		for _, path := range strings.Fields(match[1]) {
			if content, ok := f.files[path]; ok {
				out.WriteString(path + " file " + base64.StdEncoding.EncodeToString(content) + "\n")
			}
		}
		return out.String(), nil
	}
	if rest, ok := strings.CutPrefix(command, "test ! -L "); ok {
		path, _, _ := strings.Cut(rest, ";")
		content, exists := f.files[path]
		switch {
		case !exists:
			return "absent", nil
		case input == nil:
			return "present", nil
		case string(content) == string(input):
			return "same", nil
		default:
			return "differs", nil
		}
	}
	if rest, ok := strings.CutPrefix(command, `value=$(cat); case "$(cat `); ok {
		path, _, _ := strings.Cut(rest, ")")
		return map[bool]string{true: "yes", false: "no"}[strings.Contains(string(f.files[path]), string(input))], nil
	}
	for start, answer := range f.answers {
		if strings.HasPrefix(command, start) {
			return answer, nil
		}
	}
	return "", errors.New("unexpected command: " + command)
}

func (f *fake) plan(inventory Inventory, root, name string, values map[string]string) *resource.Plan {
	f.t.Helper()
	plan := &resource.Plan{Name: name}
	planner := planner{inventory: inventory, root: root, run: f.run, plan: plan, lookup: func(key string) (string, bool) { value, ok := values[key]; return value, ok }}
	writes := len(f.writes)
	if err := planner.host(f.t.Context(), inventory.host(name)); err != nil {
		f.t.Fatal(err)
	}
	if len(f.writes) != writes {
		f.t.Fatal("the plan wrote", f.writes[writes:])
	}
	// A plan would repeat a change to something that the facts do not cover.
	for _, change := range plan.Changes {
		unit := change.Action == resource.Start || change.Action == resource.Stop
		if unit && !slices.Contains(units, change.Target) {
			f.t.Fatal("unobserved unit", change.Target)
		}
		if strings.HasPrefix(change.Target, "/usr/local/bin/") && !slices.ContainsFunc(programs, func(b binary) bool { return b.path == change.Target }) {
			f.t.Fatal("unobserved program", change.Target)
		}
	}
	return plan
}

func (f *fake) apply(plan *resource.Plan) {
	f.t.Helper()
	for _, step := range plan.Steps {
		if err := step.Run(f.t.Context()); err != nil {
			f.t.Fatalf("%s: %v", step.Name, err)
		}
	}
}

func targets(plan *resource.Plan) []string {
	var result []string
	for _, change := range plan.Changes {
		result = append(result, change.Action+" "+change.Target)
	}
	return result
}
