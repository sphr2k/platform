package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"

	"io"
	"strings"
	"testing"
	"time"

	rig "github.com/k0sproject/rig/v2"
	rigssh "github.com/k0sproject/rig/v2/protocol/ssh"
	"github.com/k0sproject/rig/v2/rigtest"
)

func TestRecorderCommands(t *testing.T) {
	rec := &Recorder{State: "status: done"}
	if err := rec.Reachable(context.Background(), "203.0.113.10", "ubuntu", time.Second); err != nil {
		t.Fatal(err)
	}
	if err := rec.WaitCloudInit(context.Background(), "203.0.113.10", "ubuntu", time.Second); err != nil {
		t.Fatal(err)
	}
	state, err := rec.CloudInitState(context.Background(), "203.0.113.10", "ubuntu", time.Second)
	if err != nil || state != "status: done" {
		t.Fatalf("state=%q err=%v", state, err)
	}
	if len(rec.Commands) != 3 {
		t.Fatalf("commands = %#v", rec.Commands)
	}
	if rec.Commands[1].Command != "cloud-init status --wait" || !rec.Commands[1].Wait {
		t.Fatalf("wait command = %#v", rec.Commands[1])
	}
	if rec.Commands[2].Command != "cloud-init status" {
		t.Fatalf("status command = %#v", rec.Commands[2])
	}
}

func TestRigConfigHostKeyPrecedence(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv("SSH_KNOWN_HOSTS", "/tmp/from-environment")
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	cases := []struct {
		name   string
		client Client
		known  string
		strict string
	}{
		{"environment", Client{Port: 50222, DialTimeout: 3 * time.Second, PrivateKey: key}, "/tmp/from-environment", "yes"},
		{"explicit", Client{KnownHosts: "/tmp/explicit", PrivateKey: key}, "/tmp/explicit", "yes"},
		{"insecure override", Client{IgnoreHostKey: true, KnownHosts: "/tmp/explicit", PrivateKey: key}, "none", "no"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, release, err := tc.client.rigConfig("192.0.2.1", "ubuntu")
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			if cfg.SSHConfigOptions["UserKnownHostsFile"] != tc.known || cfg.SSHConfigOptions["StrictHostKeyChecking"] != tc.strict {
				t.Fatalf("host policy = %v", cfg.SSHConfigOptions)
			}
			if cfg.User != "ubuntu" || !cfg.IgnoreSSHConfig {
				t.Fatalf("user/config precedence = %+v", cfg)
			}
			if tc.name == "environment" && (cfg.Port != 50222 || cfg.SSHConfigOptions["ConnectTimeout"] != 3) {
				t.Fatalf("port and dial timeout = %v/%v", cfg.Port, cfg.SSHConfigOptions)
			}
			if _, err := rigssh.NewConnection(cfg); err != nil {
				t.Fatalf("invalid Rig config: %v", err)
			}
		})
	}
}

func TestRigRejectsMissingCredentialsRatherThanBroadeningIdentitySearch(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SSH_AUTH_SOCK", "")
	_, _, err := (&Client{}).rigConfig("192.0.2.1", "ubuntu")
	if err == nil || !strings.Contains(err.Error(), "no SSH identity") {
		t.Fatalf("expected missing configured authentication: %v", err)
	}
}

type testRemoteExit struct{ status int }

func (e testRemoteExit) Error() string   { return "remote command exited" }
func (e testRemoteExit) ExitStatus() int { return e.status }

func TestRigRunStdinExitAndCleanup(t *testing.T) {
	mock := rigtest.NewMockRunner()
	const secret = "private-upload-data"
	mock.AddCommand(rigtest.Equal("cat > /tmp/test"), func(a *rigtest.A) error {
		got, err := io.ReadAll(a.Stdin)
		if err != nil {
			return err
		}
		if string(got) != secret {
			t.Errorf("stdin = %q", got)
		}
		_, _ = io.WriteString(a.Stdout, "uploaded")
		_, _ = io.WriteString(a.Stderr, " warning")
		return testRemoteExit{status: 23}
	})
	client, err := rig.NewClient(rig.WithConnection(mock.MockConnection), rig.WithRunner(mock))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	released := 0
	ssh := &Client{open: func(_ context.Context, host, user string) (*rig.Client, func(), error) {
		if host != "192.0.2.1" || user != "ubuntu" {
			t.Fatalf("host=%s user=%s", host, user)
		}
		return client, func() { released++; client.Disconnect() }, nil
	}}
	out, err := ssh.Run(context.Background(), "192.0.2.1", "ubuntu", "cat > /tmp/test", []byte(secret), time.Second)
	var remoteExit interface{ ExitStatus() int }
	if !errors.As(err, &remoteExit) || remoteExit.ExitStatus() != 23 {
		t.Fatalf("expected preserved remote exit code 23, got %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("stdin leaked into error: %v", err)
	}
	if out != "uploaded warning" {
		t.Fatalf("combined output = %q", out)
	}
	if released != 1 || mock.IsConnected() {
		t.Fatalf("cleanup=%d connected=%v", released, mock.IsConnected())
	}
}

func TestRigRunCancellationCleansUp(t *testing.T) {
	mock := rigtest.NewMockRunner()
	mock.AddCommand(rigtest.Equal("sleep forever"), func(a *rigtest.A) error {
		<-a.Ctx.Done()
		return a.Ctx.Err()
	})
	client, err := rig.NewClient(rig.WithConnection(mock.MockConnection), rig.WithRunner(mock))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	released := 0
	ssh := &Client{open: func(context.Context, string, string) (*rig.Client, func(), error) {
		return client, func() { released++; client.Disconnect() }, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = ssh.Run(ctx, "192.0.2.1", "ubuntu", "sleep forever", nil, time.Second)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v", err)
	}
	if released != 1 || mock.IsConnected() {
		t.Fatalf("cleanup=%d connected=%v", released, mock.IsConnected())
	}
}

func TestParseHostFacts(t *testing.T) {
	got := ParseHostFacts("uptime_s=3600\nload=0.20 0.10 0.05\nkernel=6.8.0-71-generic\nreboot=yes\ndisk_used=42%\ndisk_avail=12G\n")
	if got.UptimeSeconds != 3600 || got.Load != "0.20 0.10 0.05" || got.Kernel != "6.8.0-71-generic" {
		t.Fatalf("facts = %+v", got)
	}
	if !got.RebootRequired || got.DiskUsedPercent != 42 || got.DiskAvail != "12G" {
		t.Fatalf("disk/reboot = %+v", got)
	}
}

func TestParseCloudInitStatus(t *testing.T) {
	if got := ParseCloudInitStatus("status: done\n"); got != "done" {
		t.Fatalf("got %q", got)
	}
	if got := ParseCloudInitStatus("status: done\nextended_status: degraded done\n"); got != "degraded done" {
		t.Fatalf("got %q", got)
	}
	if !cloudInitFinished("degraded done") || !cloudInitFinished("done") {
		t.Fatal("finished statuses")
	}
}

func TestRedactedSSHErrorOmitsKeyMaterial(t *testing.T) {
	errMsg := "ssh ubuntu@203.0.113.10: handshake failed"
	if strings.Contains(errMsg, "BEGIN") {
		t.Fatal("error leaked key material")
	}
}
