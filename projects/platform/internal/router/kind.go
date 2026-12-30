// Package router manages the VPN accesses of the LANCOM router. It runs single
// commands of its operating system LCOS over SSH and leaves all other settings alone.
package router

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/host"
	"github.com/sphr2k/platform/projects/platform/internal/inventory"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
	"github.com/sphr2k/platform/projects/platform/internal/secretref"
	"github.com/sphr2k/platform/projects/platform/internal/ssh"
)

type kind struct{ source *host.Source }

func NewKind(source *host.Source) resource.Kind { return &kind{source} }

// run executes one command on the router. The web APIs in the reference manual of LCOS 10.94 do not
// cover the VPN settings, and we found no Go module for LCOS. The other interfaces are SNMP, which
// addresses entries by numeric IDs instead of names, CWMP, which needs a configuration server, WEBconfig
// for browsers and the LANCOM cloud.
type run func(ctx context.Context, command string) (string, error)

func (k *kind) Info() resource.Info {
	return resource.Info{
		Name: "router", Plural: "router", Short: "The VPN accesses on the router", Single: true,
		Columns: []string{"STATE", "VERSION", "VPN", "TUNNELS"},
		Wide:    []string{"ADDRESS"},
	}
}

func (k *kind) load() (host.Inventory, error) {
	inventory, err := k.source.Inventory()
	if err == nil && inventory.Router == nil {
		err = errors.New("platform.yaml has no router")
	}
	return inventory, err
}

func (k *kind) Names() ([]string, error) {
	_, err := k.load()
	return []string{"router"}, err
}

// Export has nothing to write, so the command line offers no export.
func (k *kind) Export(context.Context, []string, string) ([]string, error) {
	return nil, errors.New("the router has no artifact")
}

func (k *kind) connect(ctx context.Context, inventory host.Inventory) (run, func() error, error) {
	password, err := inventory.Secrets.Providers.Resolve(inventory.Router.Password, os.LookupEnv)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: run the command through `fnox exec -- platformctl …`", err)
	}
	known, err := k.source.KnownHostsFile()
	if err != nil {
		return nil, nil, err
	}
	session, err := ssh.OpenLCOS(ctx, ssh.Target{
		Address: inventory.Router.Address, Port: 22, User: inventory.Router.User, KnownHosts: known,
	}, string(password))
	if err != nil {
		return nil, nil, fmt.Errorf("no SSH connection to the router: %w", err)
	}
	return func(ctx context.Context, command string) (string, error) { return session.Run(ctx, command, nil) },
		func() error { session.Close(); return nil }, nil
}

// read collects the tables that platformctl manages.
func read(ctx context.Context, run run) (config, error) {
	var script strings.Builder
	for _, path := range append(slices.Clone(tables), operating) {
		out, err := run(ctx, "readscript "+path)
		if err != nil {
			return config{}, fmt.Errorf("read %s: %w", path, err)
		}
		script.WriteString(out + "\n")
	}
	return parse(strings.ReplaceAll(script.String(), "\r", ""))
}

func (k *kind) Plan(ctx context.Context, _ []string) ([]*resource.Plan, error) {
	inventory, err := k.load()
	if err != nil {
		return nil, err
	}
	plan := &resource.Plan{Name: "router", Context: []resource.Field{{Name: "address", Value: resource.Text(inventory.Router.Address)}}}
	run, end, err := k.connect(ctx, inventory)
	if err != nil {
		plan.Blocked = err.Error()
		return []*resource.Plan{plan}, nil
	}
	plan.Close = end
	current, err := read(ctx, run)
	if err == nil {
		err = compare(*inventory.Router, inventory.Secrets.Providers, os.LookupEnv, current, run, plan)
	}
	if err != nil {
		plan.Blocked = err.Error()
	}
	return []*resource.Plan{plan}, nil
}

// The router would take more characters, but these need no quoting anywhere.
var strong = regexp.MustCompile(`^[A-Za-z0-9_-]{20,64}$`)

// compare adds the commands that lead from the current to the declared accesses.
func compare(router inventory.Router, providers secretref.Providers, lookup secretref.Lookup, current config, run run, plan *resource.Plan) error {
	step := func(command string) func(context.Context) error {
		return func(ctx context.Context) error { _, err := run(ctx, command); return err }
	}
	for _, name := range slices.Sorted(maps.Keys(router.VPN)) {
		reference := router.VPN[name].PSK
		psk, err := providers.Resolve(reference, lookup)
		var missing secretref.MissingError
		if err != nil && !errors.As(err, &missing) {
			return err
		}
		if err == nil && !strong.Match(psk) {
			return fmt.Errorf("%s must have 20 to 64 letters, digits, - or _", reference.Ref.Key)
		}
		desired, err := rows(router, name, string(psk))
		if err != nil {
			return err
		}
		for _, r := range desired {
			entry, exists := current.tables[r.table][r.name]
			change := resource.Change{Target: strings.TrimPrefix(r.path(), "/Setup/VPN/"), Action: resource.Create}
			if !exists {
				if missing.Key != "" && slices.ContainsFunc(r.cells, func(c cell) bool { return c.secret }) {
					plan.Needs = append(plan.Needs, missing.Key)
				}
				for _, c := range r.cells {
					if c.secret {
						c.value = "from " + reference.Ref.Key
					}
					change.Details = append(change.Details, c.column+"  "+c.value)
				}
				plan.Change(change, "Create "+change.Target, step(write("add", r, r.cells)))
				continue
			}
			var different []cell
			for _, c := range r.cells {
				switch {
				case c.secret && missing.Key != "":
					plan.Notes = append(plan.Notes, fmt.Sprintf("%s not compared, %s is not set", c.column, missing.Key))
				case entry[c.column] == c.value:
				case c.secret:
					different = append(different, c)
					change.Details = append(change.Details, c.column+"  differs from "+reference.Ref.Key)
				default:
					different = append(different, c)
					change.Details = append(change.Details, fmt.Sprintf("%s  %q → %q", c.column, entry[c.column], c.value))
				}
			}
			if len(different) > 0 {
				change.Action = resource.Update
				plan.Change(change, "Change "+change.Target, step(write("set", r, different)))
			}
		}
	}
	for _, name := range stale(router, current) {
		for _, table := range slices.Backward(tables) {
			if _, exists := current.tables[table][name]; exists {
				r := row{table: table, name: name}
				target := strings.TrimPrefix(r.path(), "/Setup/VPN/")
				plan.Change(resource.Change{Target: target, Action: resource.Delete}, "Delete "+target, step("del "+r.path()))
			}
		}
	}
	if len(router.VPN) > 0 && !strings.EqualFold(current.values[operating], "yes") {
		plan.Change(resource.Change{Target: "Operating", Action: resource.Start}, "Turn on VPN", step("set "+operating+" yes"))
	}
	return nil
}

// stale names the accesses that platformctl created and that left the inventory.
func stale(router inventory.Router, current config) []string {
	var names []string
	for _, name := range slices.Sorted(maps.Keys(current.tables[peers])) {
		if _, declared := router.VPN[strings.ToLower(name)]; !declared && current.tables[peers][name]["Comment"] == managed {
			names = append(names, name)
		}
	}
	return names
}
