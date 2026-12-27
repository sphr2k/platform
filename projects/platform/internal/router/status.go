package router

import (
	"context"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/resource"
)

// Status is the observed router.
type Status struct {
	Name    string   `json:"name"`
	Address string   `json:"address"`
	State   string   `json:"state"`
	Version string   `json:"version,omitempty"`
	Tunnels string   `json:"tunnels,omitempty"`
	VPN     []Access `json:"vpn"`
	Problem string   `json:"problem,omitempty"`
}

// Access is one declared VPN access.
type Access struct {
	Name     string   `json:"name"`
	Hostname string   `json:"hostname"`
	ClientID string   `json:"clientID"`
	Pool     string   `json:"clientPool"`
	Networks []string `json:"networks"`
}

var count = regexp.MustCompile(`INFO:\s+([0-9]+)`)

func (k *kind) Get(ctx context.Context, _ []string) ([]resource.Object, error) {
	inventory, err := k.load()
	if err != nil {
		return nil, err
	}
	status := &Status{Name: "router", Address: inventory.Router.Address, State: "Unknown"}
	for _, name := range slices.Sorted(maps.Keys(inventory.Router.VPN)) {
		vpn := inventory.Router.VPN[name]
		status.VPN = append(status.VPN, Access{name, vpn.Hostname, vpn.ClientID, vpn.ClientPool, vpn.Networks})
	}
	if err := k.observe(ctx, status); err != nil {
		status.Problem = err.Error()
	}
	return []resource.Object{status}, nil
}

func (k *kind) Describe(ctx context.Context, names []string) ([]resource.Object, error) {
	return k.Get(ctx, names)
}

func (k *kind) observe(ctx context.Context, status *Status) error {
	inventory, err := k.load()
	if err != nil {
		return err
	}
	run, end, err := k.connect(ctx, inventory)
	if err != nil {
		return err
	}
	defer end()
	current, err := read(ctx, run)
	if err != nil {
		return err
	}
	status.Version = current.version
	var plan resource.Plan
	if err := compare(*inventory.Router, inventory.Secrets.Providers, os.LookupEnv, current, run, &plan); err != nil {
		return err
	}
	status.State = "Ready"
	if len(plan.Changes) > 0 {
		status.State = "Differs"
	}
	out, err := run(ctx, "ls "+connections)
	if err != nil {
		return fmt.Errorf("read the tunnels: %w", err)
	}
	if match := count.FindStringSubmatch(out); match != nil {
		status.Tunnels = match[1]
	}
	return nil
}

func (s *Status) View() resource.View {
	state := resource.Text(s.State).As(resource.Attention)
	if s.State == "Ready" {
		state.Tone = resource.Good
	}
	names := make([]string, len(s.VPN))
	section := resource.Section{Title: "VPN", Columns: []string{"NAME", "HOSTNAME", "CLIENT", "POOL", "NETWORKS"}}
	section.Add("tunnels", resource.Text(s.Tunnels))
	for i, access := range s.VPN {
		names[i] = access.Name
		section.Rows = append(section.Rows, []resource.Value{
			resource.Text(access.Name), resource.Text(access.Hostname), resource.Text(access.ClientID),
			resource.Text(access.Pool), resource.Text(strings.Join(access.Networks, ", ")),
		})
	}
	system := resource.Section{Title: "System"}
	system.Add("address", resource.Text(s.Address))
	system.Add("version", resource.Text(s.Version))
	return resource.View{
		Name: s.Name, Status: state, Problem: s.Problem,
		Summary:  []resource.Value{state, resource.Text(s.Version), resource.Text(strings.Join(names, ", ")), resource.Text(s.Tunnels), resource.Text(s.Address)},
		Sections: []resource.Section{system, section},
	}
}
