package host

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/platform/internal/inventory"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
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
		OS:         inventory.Distribution{Distribution: "leap", Version: "16.1"},
		Kubernetes: inventory.Kubernetes{Image: inventory.Image{Distribution: "k3s", Version: "v1.35.1-k3s1"}},
		Updates:    inventory.Updates{Enabled: true, Window: inventory.Window{Timezone: "Europe/Berlin", Nodes: "04:00"}},
	}
	i.Secrets.Providers = secretref.Providers{"test": {Type: "doppler", Project: "example", Config: "test"}}
	worker := Node{Role: Agent, Architecture: "amd64", Address: "192.0.2.18", Network: StaticNetwork{MAC: "02:00:00:00:00:0a", Prefix: 24}}
	worker.JoinToken = reference("JOIN")
	i.Hosts.Nodes = map[string]Node{"central": {Role: Server, Architecture: "arm64"}, "east": worker}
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
	write(t, root, agentManifest, "  - image: "+agentProgram.repository+":v1.2.3"+pin)
	const hosts = "infrastructure/hosts/"
	write(t, root, hosts+"node/files"+seedPath, "{{ imageguard.snapshot }}\n")
	write(t, root, hosts+"node/packages", "k3s-selinux\n")
	write(t, root, hosts+"agent/files"+tokenPath, "{{ k3s.agentToken }}\n")
	write(t, root, hosts+"agent/files"+k3sConfig, "server: https://{{ cluster.apiServerHost }}:6443\nnode-label: {{ host.labels }}\n")
	write(t, root, hosts+"server/files/etc/other", "not for an agent\n")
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
		"start " + clockWait, "start " + updateTimer, "start platform-agent.service", "start k3s-agent.service"}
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
	if got := string(machine.files[k3sConfig]); got != "server: https://192.0.2.17:6443\nnode-label: [\"platform.sphr2k.io/location=home\", \"platform.sphr2k.io/role=worker\"]\n" {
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
	machine := &fake{t: t, facts: facts, answers: map[string]string{"systemctl show": "first", "umask 077; cat >" + k3sDaemon("k3s-agent.service").marker(): ""}, files: map[string][]byte{
		tokenPath: []byte("other"), seedPath: []byte("{}"), lanPath: []byte("mac-address=02:00:00:00:00:0A\naddress1=192.0.2.18/24\n"),
		k3sConfig: []byte("server: https://192.0.2.99:6443\nnode-label: [\"platform.sphr2k.io/location=home\", \"platform.sphr2k.io/role=worker\"]\n"),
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
	want := []string{"create " + agentProgram.path, "create " + k3sProgram.path, "stop firewalld.service", "stop rebootmgr.service", "start " + clockWait, "start " + updateTimer, "start platform-agent.service", "create packages"}
	if len(got) < len(want) || !slices.Equal(got[len(got)-len(want):], want) {
		t.Fatal(got)
	}
}

func TestRegistryLogin(t *testing.T) {
	inv, root := laboratory(), checkout(t)
	const path = "/etc/platform-agent/registries.yaml"
	write(t, root, "infrastructure/hosts/node/files"+path, "{{ dockerHub.username }}:{{ dockerHub.token }}\n")
	lookup := func(key string) (string, bool) { return strings.ToLower(key), true }
	if _, err := inv.files(root, "central", lookup); err == nil {
		t.Fatal("rendered a login that the inventory does not have")
	}
	inv.Platform.DockerHub = &inventory.DockerHub{Username: reference("USER"), Token: reference("HUB")}
	files, err := inv.files(root, "central", lookup)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(files, func(f file) bool { return f.path == path })
	if i < 0 || string(files[i].data) != "user:hub\n" || !files[i].secret || files[i].mode != 0o600 {
		t.Fatal("wrong login")
	}

	// A new login replaces the old one, unless the file also has a secret that would change.
	write(t, root, "infrastructure/hosts/agent/files/etc/mixed", "{{ dockerHub.token }} {{ k3s.agentToken }}\n")
	join := "K10" + strings.Repeat("a", 64) + "::test-value"
	values := map[string]string{"USER": "user", "HUB": "new-login", "JOIN": join}
	machine := &fake{t: t, facts: workerFacts(), secrets: []string{"new-login", "old-login"}, answers: map[string]string{"systemctl show": "", "systemctl enable --now": ""}, files: map[string][]byte{
		path: []byte("user:old-login\n"), "/etc/mixed": []byte("old-login other\n"), tokenPath: []byte("other"),
	}}
	plan := machine.plan(inv, root, "east", values)
	if got := targets(plan); !slices.Contains(got, "update private file registries.yaml") || slices.Contains(got, "update private file mixed") {
		t.Fatal(got)
	}
	if strings.Contains(fmt.Sprint(plan.Changes, plan.Risks, plan.Notes), "-login") || len(plan.Risks) != 2 {
		t.Fatal(plan.Changes, plan.Risks)
	}
	machine.apply(plan)
	if string(machine.files[path]) != "user:new-login\n" || !strings.HasPrefix(string(machine.files["/etc/mixed"]), "old-login ") || string(machine.files[tokenPath]) != "other" {
		t.Fatal("replaced the wrong files")
	}
}

func TestServerStartsItsDatastoreFirst(t *testing.T) {
	inv, root := laboratory(), checkout(t)
	inv.Platform.Datastore = &inventory.Datastore{Image: inventory.Image{Distribution: "t4", Version: "1.8.2"}}
	d := inv.Platform.Datastore
	d.S3.Endpoint, d.S3.Bucket = "https://s3.example.org", "state"
	d.S3.AccessKeyID, d.S3.SecretAccessKey = reference("ID"), reference("SECRET")
	const unit, environment = "/etc/systemd/system/" + datastoreUnit, "/etc/t4/environment"
	write(t, root, "infrastructure/hosts/server/files"+unit, "ExecStart=t4 run --s3-endpoint {{ datastore.endpoint }} --s3-bucket {{ datastore.bucket }}\n")
	write(t, root, "infrastructure/hosts/server/files"+environment, "ID={{ datastore.accessKeyID }}\nKEY={{ datastore.secretAccessKey }}\n")
	facts := workerFacts()
	facts[marker], facts["machine"] = "central", "aarch64"
	machine := &fake{t: t, facts: facts, secrets: []string{"hidden"}, files: map[string][]byte{}, answers: map[string]string{"systemctl show": ""}}
	values := map[string]string{"ID": "id", "SECRET": "hidden"}
	got := targets(machine.plan(inv, root, "central", values))
	for _, want := range []string{"create " + unit, "create private file environment", "create " + t4Program.path} {
		if !slices.Contains(got, want) {
			t.Fatal("missing", want, got)
		}
	}
	if !slices.Equal(got[len(got)-2:], []string{"start " + datastoreUnit, "start k3s.service"}) {
		t.Fatal(got)
	}

	// The cluster replaces the program later. A running service keeps its flags.
	facts["programs"] += "\n" + t4Program.path
	facts["active"], facts["enabled"] = datastoreUnit, datastoreUnit
	machine.files[unit] = []byte("old\n")
	plan := machine.plan(inv, root, "central", values)
	if slices.Contains(targets(plan), "create "+t4Program.path) || !slices.ContainsFunc(plan.Risks, func(risk string) bool { return strings.HasPrefix(risk, datastoreUnit) }) {
		t.Fatal(targets(plan), plan.Risks)
	}

	// An agent knows nothing of the datastore.
	write(t, root, "infrastructure/hosts/agent/files/etc/leak", "{{ datastore.secretAccessKey }}\n")
	if _, err := inv.files(root, "east", func(key string) (string, bool) { return "x", true }); err == nil {
		t.Fatal("an agent received the credentials of the datastore")
	}
}

func TestPublicPartOfAPrivateFileChanges(t *testing.T) {
	inv, root := laboratory(), checkout(t)
	const tunnel = connections + "tunnel.nmconnection"
	write(t, root, "infrastructure/hosts/east/files"+tunnel, "private-key={{ k3s.agentToken }}\nendpoint=192.0.2.2\n")
	join := "K10" + strings.Repeat("a", 64) + "::test-value"
	machine := &fake{t: t, facts: workerFacts(), secrets: []string{join}, answers: map[string]string{"systemctl": ""}, files: map[string][]byte{
		tokenPath: []byte(join), tunnel: []byte("private-key=" + join + "\nendpoint=192.0.2.1\n"),
	}}
	values := map[string]string{"JOIN": join}
	plan := machine.plan(inv, root, "east", values)
	if !slices.Contains(targets(plan), "update private file tunnel.nmconnection") || len(plan.Risks) != 0 || !strings.Contains(strings.Join(plan.Notes, ""), "network") {
		t.Fatal(targets(plan), plan.Risks, plan.Notes)
	}
	if strings.Contains(fmt.Sprint(plan.Changes), join) {
		t.Fatal("the plan shows the secret")
	}
	machine.apply(plan)
	if string(machine.files[tunnel]) != "private-key="+join+"\nendpoint=192.0.2.2\n" || !strings.Contains(machine.scripts[tunnel], "chmod 600") {
		t.Fatal("wrong tunnel")
	}

	machine.files[tunnel] = []byte("private-key=other\nendpoint=192.0.2.1\n")
	plan = machine.plan(inv, root, "east", values)
	if slices.Contains(targets(plan), "update private file tunnel.nmconnection") || len(plan.Risks) != 1 || !strings.Contains(plan.Risks[0], "rotation") {
		t.Fatal(targets(plan), plan.Risks)
	}
}

// Every file of a daemon counts, also a private one and a drop-in, until another process runs.
func TestRunningDaemonsAreOutdated(t *testing.T) {
	inv := laboratory()
	inv.Platform.Datastore = &inventory.Datastore{Image: inventory.Image{Distribution: "t4", Version: "1.8.2"}}
	d := inv.Platform.Datastore
	d.S3.AccessKeyID, d.S3.SecretAccessKey = reference("ID"), reference("SECRET")
	const dropIn, environment = systemdUnits + datastoreUnit + ".d/50-backup.conf", "/etc/t4/environment"
	const private, keepalived = "/etc/rancher/k3s/config.yaml.d/90-private.yaml", "/etc/keepalived/keepalived.conf"
	server := "infrastructure/hosts/server/files"
	facts := workerFacts()
	facts[marker], facts["machine"] = "central", "aarch64"
	facts["active"], facts["enabled"] = datastoreUnit+"\nk3s.service", datastoreUnit+"\nk3s.service"
	values := map[string]string{"ID": "id", "SECRET": "hidden"}
	for path, unit := range map[string]string{dropIn: datastoreUnit, environment: datastoreUnit, private: "k3s.service", keepalived: ""} {
		root := checkout(t)
		content := "new\n"
		if path == environment || path == private {
			content = "{{ datastore.secretAccessKey }}\n"
		}
		write(t, root, server+path, content)
		machine := &fake{t: t, facts: facts, files: map[string][]byte{}, answers: map[string]string{"systemctl show": "first", "systemctl enable": "", "systemctl disable": "", "umask 077; cat >/run/platformctl-restart-" + unit: ""}}
		plan := machine.plan(inv, root, "central", values)
		outdated := func(plan *resource.Plan) []string {
			return slices.DeleteFunc([]string{datastoreUnit, "k3s.service"}, func(unit string) bool {
				return !slices.ContainsFunc(plan.Risks, func(risk string) bool { return strings.HasPrefix(risk, unit+" ") })
			})
		}
		if got := outdated(plan); strings.Join(got, "") != unit {
			t.Fatalf("%s: %q, %q", path, got, plan.Risks)
		}
		for _, step := range plan.Steps {
			if step.Name != "Write "+path {
				continue
			}
			if err := step.Run(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		want, _ := activation(path)
		if script, ok := machine.scripts[path]; !ok || !strings.HasSuffix(script, want) {
			t.Fatalf("%s is not activated: %s", path, script)
		}
		if unit == "" {
			continue
		}
		show := "systemctl show -p InvocationID --value "
		machine.answers = map[string]string{show + datastoreUnit: "second", show + "k3s.service": "second"}
		machine.answers[show+unit] = "first\nfirst"
		if got := outdated(machine.plan(inv, root, "central", values)); strings.Join(got, "") != unit {
			t.Fatalf("%s: forgotten after the apply: %q", path, got)
		}
	}
}

func TestAgentBecomesServer(t *testing.T) {
	inv, root := laboratory(), checkout(t)
	inv.Platform.Datastore = &inventory.Datastore{Image: inventory.Image{Distribution: "t4", Version: "1.8.2"}}
	east := inv.Hosts.Nodes["east"]
	east.Role, east.JoinToken = Server, secretref.Value{}
	inv.Hosts.Nodes["east"] = east
	inv.Platform.Kubernetes.AgentToken, inv.Platform.Kubernetes.ServerToken = reference("PASSWORD"), reference("SERVER")
	write(t, root, "infrastructure/hosts/server/files/etc/taints", "{{ host.taints }}\n")
	write(t, root, "infrastructure/hosts/server/files"+tokenPath, "{{ k3s.agentToken }}\n")
	const serverToken = "/var/lib/rancher/k3s/server-token"
	write(t, root, "infrastructure/hosts/server/files"+serverToken, "{{ k3s.serverToken }}\n")
	write(t, root, "infrastructure/hosts/agent/files/etc/agent", "not for a server\n")
	facts := workerFacts()
	facts["active"], facts["enabled"] = "k3s-agent.service", "k3s-agent.service"
	machine := &fake{t: t, facts: facts, files: map[string][]byte{}, answers: map[string]string{"systemctl show": ""}}
	plan := machine.plan(inv, root, "east", map[string]string{"PASSWORD": "password", "SERVER": "hidden"})
	got := targets(plan)
	want := []string{"create " + t4Program.path, "stop k3s-agent.service", "start " + clockWait, "start " + updateTimer, "start platform-agent.service", "start " + datastoreUnit, "start k3s.service"}
	if len(got) < len(want) || !slices.Equal(got[len(got)-len(want):], want) {
		t.Fatal(got)
	}
	if !slices.Contains(got, "create private file server-token") || slices.Contains(got, "create /etc/agent") {
		t.Fatal(got)
	}
	// Without a taint it still runs ordinary pods.
	east.Taints = []string{"node-role.kubernetes.io/control-plane:NoSchedule"}
	free := inv.placement("east")[roleLabel]
	inv.Hosts.Nodes["east"] = east
	files, err := inv.files(root, "east", func(string) (string, bool) { return "x", true })
	if err != nil || free != "worker" || inv.placement("east")[roleLabel] != "control-plane" {
		t.Fatal(free, err)
	}
	if i := slices.IndexFunc(files, func(f file) bool { return f.path == "/etc/taints" }); i < 0 || string(files[i].data) != "[\"node-role.kubernetes.io/control-plane:NoSchedule\"]\n" {
		t.Fatal("wrong taints")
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
	inventory.Hosts.Defaults.SSH = Settings{User: "root", Port: 22, AuthorizedKeys: []string{"ssh-ed25519 public"}}
	write(t, root, "infrastructure/hosts/east/files"+connections+"tunnel.nmconnection", "private-key={{ k3s.agentToken }}\n")
	files, err := inventory.combustion(root, "east")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, f.name)
	}
	if !slices.Equal(names, []string{"authorized_keys", "NetworkManager_system-connections_lan.nmconnection", "preset", "script"}) {
		t.Fatal(names)
	}
	if script := string(files[3].data); !strings.Contains(script, "install -D -m 600 NetworkManager_system-connections_lan.nmconnection "+lanPath+"\n") {
		t.Fatal(script)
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
