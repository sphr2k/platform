package host

import (
	"archive/tar"
	"bytes"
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
	path := filepath.Join(root, name)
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
	i.Platform = &inventory.Platform{
		OS:      inventory.Distribution{Distribution: "leap", Version: "16.1"},
		Updates: inventory.Updates{Enabled: true, Window: inventory.Window{Timezone: "Europe/Berlin", ControlPlane: "03:00", Worker: "04:00"}},
	}
	i.Secrets.Providers = secretref.Providers{"test": {Type: "doppler", Project: "example", Config: "test"}}
	worker := Node{Role: "agent", Architecture: "amd64", Address: "192.0.2.18", Network: StaticNetwork{MAC: "02:00:00:00:00:0a", Prefix: 24}}
	worker.K3s.AgentToken = reference("JOIN")
	i.Hosts.Nodes = map[string]Node{"central": {Role: "server", Architecture: "arm64"}, "east": worker}
	return i
}

const (
	tokenPath = "/var/lib/rancher/k3s/agent-token"
	seedPath  = "/var/lib/rancher/platform-agent/imageguard.json"
	k3sConfig = "/etc/rancher/k3s/config.yaml"
	lanPath   = connections + "lan.nmconnection"
)

// checkout is a Homelab repository with the files of a worker.
func checkout(t *testing.T) string {
	root := t.TempDir()
	write(t, root, "cluster/platform/15-platform-operator/30-imageguard.yaml", "apiVersion: platform.sphr2k.io/v1alpha1\nkind: ImageGuardPolicy\nmetadata: {name: default}\nspec: {mode: enforce}\n")
	pin := "@sha256:" + strings.Repeat("a", 64) + "\n"
	write(t, root, agentProgram.manifest, "  - image: "+agentProgram.repository+":v1.2.3"+pin)
	write(t, root, k3sProgram.manifest, "  image: "+k3sProgram.repository+":v1.35.1-k3s1"+pin)
	const hosts = "infrastructure/hosts/"
	write(t, root, hosts+"common/files"+seedPath, "{{ imageguard.snapshot }}\n")
	write(t, root, hosts+"common/packages", "k3s-selinux\n")
	write(t, root, hosts+"worker/files"+tokenPath, "{{ k3s.agentToken }}\n")
	write(t, root, hosts+"worker/files"+k3sConfig, "server: https://{{ cluster.apiServerHost }}:6443\nnode-label: {{ host.labels }}\n")
	write(t, root, hosts+"control-plane/files/etc/other", "not for a worker\n")
	write(t, root, hosts+"east/files"+lanPath, "mac-address={{ host.mac }}\naddress1={{ host.address }}/{{ host.prefix }}\n")
	return root
}

func workerFacts() map[string]string {
	return map[string]string{
		marker: "east", "/etc/os-release": "ID=\"opensuse-leap\"\nVARIANT_ID=\"transactional\"\nVERSION_ID=\"16.1\"", "machine": "x86_64",
		"agent": `{"version":"v1.2.3"}`, "programs": k3sProgram.path, "packages": "k3s-selinux",
	}
}

func TestNewWorkerConvergesOnce(t *testing.T) {
	inventory, root := laboratory(), checkout(t)
	token := "K10" + strings.Repeat("a", 64) + "::test-value"
	machine := &fake{t: t, facts: workerFacts(), files: map[string][]byte{}, secrets: []string{token}, answers: map[string]string{"systemctl show": "", "systemctl enable --now": ""}}

	plan := machine.plan(inventory, root, "east", nil)
	if !slices.Equal(plan.Needs, []string{"JOIN"}) {
		t.Fatal("the plan must name the missing value", plan.Needs)
	}
	values := map[string]string{"JOIN": token}
	plan = machine.plan(inventory, root, "east", values)
	want := []string{"create " + lanPath, "create " + k3sConfig, "create private file agent-token", "create private file imageguard.json",
		"start " + clockWait, "start platform-agent.service", "start " + updateTimer, "start k3s-agent.service"}
	if got := targets(plan); !slices.Equal(got, want) || len(plan.Needs) != 0 || len(plan.Notes) != 1 {
		t.Fatal(got, plan.Needs, plan.Notes)
	}
	machine.apply(plan)
	if string(machine.files[tokenPath]) != token+"\n" || !strings.Contains(string(machine.files[seedPath]), "enforce") {
		t.Fatal("wrong private files")
	}
	if got := string(machine.files[lanPath]); got != "mac-address=02:00:00:00:00:0A\naddress1=192.0.2.18/24\n" {
		t.Fatal(got)
	}
	if got := string(machine.files[k3sConfig]); got != "server: https://192.0.2.17:6443\nnode-label: [\"platform.sphr2k.io/role=worker\"]\n" {
		t.Fatal(got)
	}

	units := "k3s-agent.service\nplatform-agent.service\n" + clockWait + "\n" + updateTimer
	machine.facts["active"], machine.facts["enabled"] = units, units
	// The operator owns the policy on the host after the first start.
	machine.files[seedPath] = []byte("newer")
	if plan = machine.plan(inventory, root, "east", values); len(plan.Changes) != 0 || len(plan.Risks) != 0 {
		t.Fatal("not converged", targets(plan), plan.Risks)
	}
}

func TestExistingValuesAndRunningServicesStay(t *testing.T) {
	inventory, root := laboratory(), checkout(t)
	units := "k3s-agent.service\nplatform-agent.service\n" + clockWait + "\n" + updateTimer
	facts := workerFacts()
	facts["active"], facts["enabled"] = units, units
	machine := &fake{t: t, facts: facts, answers: map[string]string{"systemctl show": "first", "umask 077; cat >" + restartMarker: ""}, files: map[string][]byte{
		tokenPath: []byte("other"), seedPath: []byte("{}"), lanPath: []byte("mac-address=02:00:00:00:00:0A\naddress1=192.0.2.18/24\n"),
		k3sConfig: []byte("server: https://192.0.2.99:6443\nnode-label: [\"platform.sphr2k.io/role=worker\"]\n"),
	}}
	values := map[string]string{"JOIN": "K10" + strings.Repeat("b", 64) + "::next"}
	plan := machine.plan(inventory, root, "east", values)
	if got := targets(plan); !slices.Equal(got, []string{"update " + k3sConfig}) || len(plan.Changes[0].Details) != 2 {
		t.Fatal(got, plan.Changes)
	}
	if len(plan.Risks) != 2 || !strings.Contains(plan.Risks[0], "rotation") || !strings.Contains(plan.Risks[1], "restarted") {
		t.Fatal(plan.Risks)
	}
	machine.apply(plan)
	if string(machine.files[tokenPath]) != "other" {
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

func TestMissingPackagesHoldK3sBack(t *testing.T) {
	inventory, root := laboratory(), checkout(t)
	facts := workerFacts()
	facts["packages"], facts["programs"], facts["agent"], facts["enabled"] = "", "", "", "firewalld.service\nrebootmgr.service"
	machine := &fake{t: t, facts: facts, files: map[string][]byte{}, answers: map[string]string{"systemctl show": ""}}
	got := targets(machine.plan(inventory, root, "east", nil))
	want := []string{"create " + agentProgram.path, "create " + k3sProgram.path, "stop firewalld.service", "stop rebootmgr.service", "start " + clockWait, "start platform-agent.service", "start " + updateTimer, "create packages"}
	if len(got) < len(want) || !slices.Equal(got[len(got)-len(want):], want) {
		t.Fatal(got)
	}
}

func TestPlanRefusesTheWrongMachine(t *testing.T) {
	inventory := laboratory()
	for heading, text := range map[string]string{marker: "west", "machine": "aarch64", "/etc/os-release": "ID=debian"} {
		facts := workerFacts()
		facts[heading] = text
		machine := &fake{t: t, facts: facts}
		if plan := machine.plan(inventory, "missing", "east", nil); plan.Blocked == "" || len(plan.Steps) != 0 {
			t.Fatalf("accepted %s=%q", heading, text)
		}
	}
}

func TestMediaContainsNoSecret(t *testing.T) {
	inventory, root := laboratory(), checkout(t)
	inventory.Hosts.Defaults.SSH.AuthorizedKeys = []string{"ssh-ed25519 public"}
	write(t, root, "infrastructure/hosts/east/files"+connections+"tunnel.nmconnection", "private-key={{ k3s.agentToken }}\n")
	to, err := inventory.exportMedia(root, "east", filepath.Join(t.TempDir(), "media"))
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(to, "combustion"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if !slices.Equal(names, []string{"NetworkManager_system-connections_lan.nmconnection", "authorized_keys", "preset", "script"}) {
		t.Fatal(names)
	}
	script, err := os.ReadFile(filepath.Join(to, "combustion", "script"))
	if err != nil || !strings.HasPrefix(string(script), "#!/bin/bash\n# combustion: network\n") ||
		!strings.Contains(string(script), "install -D -m 600 NetworkManager_system-connections_lan.nmconnection "+lanPath+"\n") {
		t.Fatal(string(script), err)
	}
}

func TestProgram(t *testing.T) {
	var image bytes.Buffer
	archive := tar.NewWriter(&image)
	for name, content := range map[string]string{"etc/other": "no", "opt/k3s": "binary"} {
		if err := archive.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := program(bytes.NewReader(image.Bytes()), "/opt/k3s"); err != nil || string(got) != "binary" {
		t.Fatal(string(got), err)
	}
	if _, err := program(bytes.NewReader(image.Bytes()), "/opt/missing"); err == nil {
		t.Fatal("found a missing program")
	}
}

func TestEdgeConverges(t *testing.T) {
	inventory, root := laboratory(), t.TempDir()
	inventory.Edge = &Edge{Name: "edge", Model: "generic", Architecture: "amd64", Key: reference("WIREGUARD")}
	inventory.Gateway.Address = "10.0.0.2"
	write(t, root, "infrastructure/00-oci-ingress/ingress.nft", "address: WORKER_IP\n")
	for _, name := range []string{"70-edge", "80-network", "90-ingress"} {
		write(t, root, "infrastructure/hosts/edge/oem/"+name+".yaml", "#cloud-config\n# {{ edge.update }}\n")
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
