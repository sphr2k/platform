package host

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/platform/internal/inventory"
	"github.com/sphr2k/platform/projects/platform/internal/secretref"
)

func reference(key string) secretref.Value {
	return secretref.Value{Ref: secretref.Ref{Provider: "test", Key: key}}
}

func write(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, "infrastructure", name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func laboratory() Inventory {
	var i Inventory
	i.Cluster = &inventory.Cluster{API: "192.0.2.17"}
	i.Platform = &inventory.Platform{Kubernetes: inventory.Distribution{Version: "1.34"}}
	i.Secrets.Providers = secretref.Providers{"test": {Type: "doppler", Project: "example", Config: "test"}}
	worker := Node{Role: "agent", Model: "generic", Architecture: "amd64", Image: "ghcr.io/sphr2k/platform/kairos-k3s@sha256:" + strings.Repeat("a", 64)}
	worker.K3s.AgentToken = reference("JOIN")
	i.Hosts.Nodes = map[string]Node{"central": {Role: "server", Model: "generic", Architecture: "amd64"}, "east": worker}
	return i
}

func workerFacts() map[string]string {
	return map[string]string{
		marker: "east", "/etc/kairos-release": `KAIROS_MODEL="generic"`, "machine": "x86_64", "mode": "active_mode",
		"mounts": "/oem\n/usr/local\n/var/lib/rancher", "programs": "/usr/bin/k3s",
	}
}

func TestNewWorkerConvergesOnce(t *testing.T) {
	inventory, root := laboratory(), t.TempDir()
	write(t, root, "hosts/worker/oem/90-k3s.yaml", "#cloud-config\nstages: {}\n")
	token := "K10" + strings.Repeat("a", 64) + "::test-value"
	machine := &fake{t: t, facts: workerFacts(), files: map[string][]byte{}, secrets: []string{token}, answers: map[string]string{"systemctl show": "", "systemctl start": ""}}

	plan := machine.plan(inventory, root, "east", nil)
	if !slices.Equal(plan.Needs, []string{"JOIN"}) {
		t.Fatal("the plan must name the missing value", plan.Needs)
	}
	values := map[string]string{"JOIN": token}
	plan = machine.plan(inventory, root, "east", values)
	want := []string{"create private file agent-token", "create private file 90-private.yaml", "create OEM stage 89-platform-update.yaml", "create OEM stage 90-k3s.yaml", "start k3s-agent.service"}
	if got := targets(plan); !slices.Equal(got, want) || len(plan.Needs) != 0 || len(plan.Notes) != 1 {
		t.Fatal(got, plan.Needs, plan.Notes)
	}
	machine.apply(plan)
	if string(machine.files[privateDir+"90-private.yaml"]) != `{"server":"https://192.0.2.17:6443"}` || string(machine.files[privateDir+"agent-token"]) != token {
		t.Fatal("wrong private files")
	}

	live, err := inventory.updateConfig("east")
	if err != nil {
		t.Fatal(err)
	}
	machine.facts["active"], machine.facts[topologyPath] = "k3s-agent.service", string(live)
	machine.answers = map[string]string{"systemctl show": "first", agentBinary + " server-update initialize": ""}
	plan = machine.plan(inventory, root, "east", values)
	if got := targets(plan); !slices.Equal(got, []string{"create update journal"}) {
		t.Fatal(got)
	}
	machine.facts[updateState+"state.json"] = "{}"
	if plan = machine.plan(inventory, root, "east", nil); len(plan.Changes) != 0 || len(plan.Risks) != 0 {
		t.Fatal("not converged", targets(plan), plan.Risks)
	}
}

func TestExistingValuesAndRunningServicesStay(t *testing.T) {
	inventory, root := laboratory(), t.TempDir()
	write(t, root, "hosts/worker/oem/90-k3s.yaml", "#cloud-config\nflag: new\n")
	live, err := inventory.updateConfig("east")
	if err != nil {
		t.Fatal(err)
	}
	stage, _, err := inventory.topology("east", nil)
	if err != nil {
		t.Fatal(err)
	}
	facts := workerFacts()
	facts["active"], facts[topologyPath], facts[updateState+"state.json"] = "k3s-agent.service", string(live), "{}"
	machine := &fake{t: t, facts: facts, answers: map[string]string{"systemctl show": "first", "umask 077; cat >" + restartMarker: ""}, files: map[string][]byte{
		privateDir + "agent-token": []byte("other"), privateDir + "90-private.yaml": []byte(`{"server":"https://192.0.2.17:6443"}`),
		"/oem/" + topologyStage: stage.data, "/oem/90-k3s.yaml": []byte("#cloud-config\nflag: old\n"),
	}}
	plan := machine.plan(inventory, root, "east", map[string]string{"JOIN": "K10" + strings.Repeat("b", 64) + "::next"})
	if got := targets(plan); !slices.Equal(got, []string{"update OEM stage 90-k3s.yaml"}) || !slices.Equal(plan.Changes[0].Details, []string{"flag  old → new"}) {
		t.Fatal(got, plan.Changes)
	}
	if len(plan.Risks) != 2 || !strings.Contains(plan.Risks[0], "rotation") || !strings.Contains(plan.Risks[1], "restarted") {
		t.Fatal(plan.Risks)
	}
	machine.apply(plan)
	if string(machine.files[privateDir+"agent-token"]) != "other" {
		t.Fatal("replaced an existing secret")
	}
	// The process still runs with the old flags until it is another one.
	machine.answers["systemctl show"] = "first\nfirst"
	if plan = machine.plan(inventory, root, "east", nil); len(plan.Changes) != 0 || len(plan.Risks) != 1 {
		t.Fatal(targets(plan), plan.Risks)
	}
	machine.answers["systemctl show"] = "second\nfirst"
	if plan = machine.plan(inventory, root, "east", nil); len(plan.Risks) != 0 {
		t.Fatal(plan.Risks)
	}
}

func TestPlanRefusesTheWrongMachine(t *testing.T) {
	inventory := laboratory()
	for heading, text := range map[string]string{marker: "west", "machine": "aarch64", "mode": "recovery_mode", "mounts": "/oem", "programs": ""} {
		facts := workerFacts()
		facts[heading] = text
		machine := &fake{t: t, facts: facts}
		if plan := machine.plan(inventory, "missing", "east", nil); plan.Blocked == "" || len(plan.Steps) != 0 {
			t.Fatalf("accepted %s=%q", heading, text)
		}
	}
}

func TestEdgeConverges(t *testing.T) {
	inventory, root := laboratory(), t.TempDir()
	inventory.Platform.Updates.Enabled = true
	inventory.Edge = &Edge{Name: "edge", Model: "generic", Architecture: "amd64", Key: reference("WIREGUARD")}
	inventory.Gateway.Address = "10.0.0.2"
	write(t, root, "00-oci-ingress/ingress.nft", "address: WORKER_IP\n")
	for _, name := range []string{"70-edge", "80-network", "90-ingress"} {
		write(t, root, "hosts/edge/oem/"+name+".yaml", "#cloud-config\n# {{ edge.update }}\n")
	}
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	machine := &fake{t: t, secrets: []string{key}, files: map[string][]byte{}, answers: map[string]string{nft + " --check": "", "install -d": "", "chgrp": "", "systemctl is-active": ""}, facts: map[string]string{
		"hostname": "edge", "/etc/kairos-release": "x", "machine": "x86_64", "mode": "active_mode", "mounts": "/oem\n/usr/local", "programs": "/usr/sbin/nft",
	}}
	values := map[string]string{"WIREGUARD": key}
	plan := machine.plan(inventory, root, "edge", values)
	if len(plan.Changes) != 4 || !strings.Contains(plan.Steps[len(plan.Steps)-1].Name, "Check tunnel") {
		t.Fatal(targets(plan))
	}
	machine.apply(plan)
	if string(machine.files[edgeKeyPath]) != key+"\n" || !strings.Contains(string(machine.files["/oem/70-edge.yaml"]), `"enabled":false`) {
		t.Fatal("wrong key, or an updater without an approved image is enabled")
	}
	plan = machine.plan(inventory, root, "edge", values)
	if got := targets(plan); !slices.Equal(got, []string{"update OEM stage 90-ingress.yaml"}) {
		t.Fatal("inactive rules must be activated again", got)
	}
	machine.files[edgeRules] = []byte("address: 10.0.0.2\n")
	if plan = machine.plan(inventory, root, "edge", values); len(plan.Steps) != 0 {
		t.Fatal("not converged", targets(plan))
	}
}
