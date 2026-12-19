package worker

import (
	"context"
	"io"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	rig "github.com/k0sproject/rig/v2"
	"github.com/k0sproject/rig/v2/remotefs"
	"github.com/k0sproject/rig/v2/rigtest"
)

type recoveryFS struct {
	remotefs.FS
	removed  []string
	restored []string
}

func (f *recoveryFS) ReadFile(string) ([]byte, error) {
	return []byte(`{"paths":["/var/lib/kubelet/config.yaml","/etc/systemd/system/kubelet.service.d/90-homelab.conf"],"existing":["/var/lib/kubelet/config.yaml"]}`), nil
}
func (f *recoveryFS) Stat(string) (fs.FileInfo, error) {
	return fs.Stat(fstest.MapFS{"file": &fstest.MapFile{Mode: 0755}}, "file")
}
func (f *recoveryFS) MkdirAll(string, fs.FileMode) error { return nil }
func (f *recoveryFS) CreateTemp(dir, prefix string) (string, error) {
	return dir + "/" + prefix + "test", nil
}
func (f *recoveryFS) Remove(path string) error { f.removed = append(f.removed, path); return nil }
func (f *recoveryFS) RemoveAll(string) error   { return nil }
func (f *recoveryFS) Rename(_, target string) error {
	f.restored = append(f.restored, target)
	return nil
}

func TestRigRecoveryRestoresKubeletWithoutTouchingRuntime(t *testing.T) {
	mock := rigtest.NewMockRunner()
	mock.AddCommandSuccess(func(string) bool { return true })
	client, err := rig.NewClient(rig.WithConnection(mock.MockConnection), rig.WithRunner(mock))
	if err != nil {
		t.Fatal(err)
	}
	files := &recoveryFS{}
	host := &hostOps{client: client, fs: files}
	if err = host.recoverHost(context.Background(), []string{componentKubelet}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"/var/lib/kubelet/config.yaml"} {
		if !contains(files.restored, want) {
			t.Fatalf("missing restoration: %s (%v)", want, files.restored)
		}
	}
	if !contains(files.removed, "/etc/systemd/system/kubelet.service.d/90-homelab.conf") {
		t.Fatal("new drop-in was not removed")
	}
	commands := strings.Join(mock.Commands(), "\n")
	if !strings.Contains(commands, "systemctl restart kubelet") {
		t.Fatalf("no kubelet restart: %s", commands)
	}
	for _, forbidden := range []string{"containerd", "runc", "drain", "evict", "internal worker"} {
		if strings.Contains(commands, forbidden) {
			t.Fatalf("recovery touched %s: %s", forbidden, commands)
		}
	}
}

func TestRigTokenUsesStdin(t *testing.T) {
	mock := rigtest.NewMockRunner()
	const secret = "test-sensitive-token"
	mock.AddCommand(func(string) bool { return true }, func(a *rigtest.A) error {
		if strings.Contains(a.Command, secret) {
			t.Fatal("token exposed in command")
		}
		b := make([]byte, len(secret)+1)
		if _, err := a.Stdin.Read(b); err != nil {
			return err
		}
		if string(b) != secret+"\n" {
			t.Fatal("token missing from stdin")
		}
		return nil
	})
	client, err := rig.NewClient(rig.WithConnection(mock.MockConnection), rig.WithRunner(mock))
	if err != nil {
		t.Fatal(err)
	}
	host := &hostOps{client: client}
	if _, err = host.command(context.Background(), []string{"MISE_GITHUB_TOKEN=" + secret}, "mise", "install", "--system", "--locked"); err != nil {
		t.Fatal(err)
	}
}

func TestRigConvergedVersionsExecuteNoHostCommands(t *testing.T) {
	versions := map[string]string{componentKubelet: "1.37.0", componentCRIO: "1.36.3", componentRunc: "1.4.3", componentCrictl: "1.37.0", componentFabrik: "0.89.0"}
	changed := activationComponents(Inspection{Versions: versions}, versions, false)
	mock := rigtest.NewMockRunner()
	client, err := rig.NewClient(rig.WithConnection(mock.MockConnection), rig.WithRunner(mock))
	if err != nil {
		t.Fatal(err)
	}
	host := &hostOps{client: client}
	if err = host.activateHost(context.Background(), changed); err != nil {
		t.Fatal(err)
	}
	if len(mock.Commands()) != 0 {
		t.Fatalf("converged activation ran commands: %v", mock.Commands())
	}
}

type packageRecoveryFS struct{ recoveryFS }

func (f *packageRecoveryFS) ReadFile(string) ([]byte, error) {
	return []byte(`{"paths":["/var/lib/kubelet/config.yaml"],"existing":["/var/lib/kubelet/config.yaml"],"packages":{"cri-o":"1.36.3-old"}}`), nil
}
func TestRecoveryRefusesToPretendPackageDowngrade(t *testing.T) {
	mock := rigtest.NewMockRunner()
	mock.AddCommand(rigtest.Contains("dpkg-query"), func(a *rigtest.A) error { _, err := io.WriteString(a.Stdout, "1.36.3-new installed"); return err })
	client, err := rig.NewClient(rig.WithConnection(mock.MockConnection), rig.WithRunner(mock))
	if err != nil {
		t.Fatal(err)
	}
	files := &packageRecoveryFS{}
	host := &hostOps{client: client, fs: files}
	err = host.recoverHost(context.Background(), []string{componentCRIO})
	if err == nil || !strings.Contains(err.Error(), "automatic package rollback is not supported") {
		t.Fatalf("error=%v", err)
	}
	if len(files.restored) != 0 {
		t.Fatal("restored configuration across incompatible package versions")
	}
}

func TestFabrikBootstrapActivationDoesNotTouchDataplane(t *testing.T) {
	mock := rigtest.NewMockRunner()
	mock.AddCommand(func(s string) bool { return strings.Contains(s, "mise") && strings.Contains(s, "which") }, func(a *rigtest.A) error { _, err := io.WriteString(a.Stdout, "/opt/mise/fabrik"); return err })
	mock.AddCommandSuccess(func(s string) bool { return !strings.Contains(s, "mise") })
	client, err := rig.NewClient(rig.WithConnection(mock.MockConnection), rig.WithRunner(mock))
	if err != nil {
		t.Fatal(err)
	}
	files := &recoveryFS{}
	host := &hostOps{client: client, fs: files}
	if err := host.activateHost(context.Background(), []string{componentFabrik}); err != nil {
		t.Fatal(err)
	}
	if !contains(files.restored, "/usr/local/bin/fabrik") {
		t.Fatalf("bootstrap link not updated: %v", files.restored)
	}
	for _, command := range mock.Commands() {
		if strings.Contains(command, "systemctl") || strings.Contains(command, "fabrik-dataplane") || strings.Contains(command, "/var/lib/fabrik/") {
			t.Fatalf("dataplane command: %s", command)
		}
	}
	wanted := map[string]string{componentFabrik: "0.105.0", componentKubelet: "1.37.0", componentCRIO: "1.37.2", componentRunc: "1.0.0", componentCrictl: "1.0.0"}
	before := Inspection{API: "https://api", ClaimName: "claim", Versions: map[string]string{componentFabrik: "0.89.0", componentKubelet: "1.37.0", componentCRIO: "1.37.2", componentRunc: "1.0.0", componentCrictl: "1.0.0"}}
	ignoreJoinedBootstrapVersion(wanted, before, "https://api")
	if changed := activationComponents(before, wanted, false); len(changed) != 0 {
		t.Fatalf("joined node activation = %v", changed)
	}
	if changes := versionChanges(before.Versions, wanted); len(changes) != 0 {
		t.Fatalf("joined node version changes = %v", changes)
	}
}

func TestBootstrapVersionRequiredUntilJoined(t *testing.T) {
	for _, current := range []Inspection{{}, {API: "https://api"}, {API: "https://other", ClaimName: "claim"}} {
		wanted := map[string]string{componentFabrik: "0.105.0"}
		ignoreJoinedBootstrapVersion(wanted, current, "https://api")
		changes := versionChanges(map[string]string{componentFabrik: "0.89.0"}, wanted)
		if len(changes) != 1 || !strings.Contains(changes[0], "Fabrik bootstrap CLI (not dataplane)") {
			t.Fatalf("inspection %+v: changes %v", current, changes)
		}
	}
}
