package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	rig "github.com/k0sproject/rig/v2"
	"github.com/k0sproject/rig/v2/rigtest"
	cryptossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

func signer(t *testing.T) (ed25519.PrivateKey, cryptossh.Signer) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := cryptossh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, s
}

func serveAgent(t *testing.T, key ed25519.PrivateKey) {
	t.Helper()
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: key}); err != nil {
		t.Fatal(err)
	}
	// Unix socket paths are short, so the directory of the test is too deep.
	dir, err := os.MkdirTemp("", "agent")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close(); os.RemoveAll(dir) })
	t.Setenv("SSH_AUTH_SOCK", listener.Addr().String())
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go agent.ServeAgent(keyring, connection)
		}
	}()
}

func TestOpenAcceptsOnlyTheKnownHostKey(t *testing.T) {
	clientKey, client := signer(t)
	_, server := signer(t)
	_, other := signer(t)
	serveAgent(t, clientKey)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	config := &cryptossh.ServerConfig{PublicKeyCallback: func(_ cryptossh.ConnMetadata, key cryptossh.PublicKey) (*cryptossh.Permissions, error) {
		if string(key.Marshal()) != string(client.PublicKey().Marshal()) {
			return nil, errors.New("unknown key")
		}
		return nil, nil
	}}
	config.AddHostKey(server)
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				connection, channels, requests, err := cryptossh.NewServerConn(raw, config)
				if err != nil {
					_ = raw.Close()
					return
				}
				defer connection.Close()
				go cryptossh.DiscardRequests(requests)
				for channel := range channels {
					_ = channel.Reject(cryptossh.Prohibited, "test")
				}
			}()
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	for name, tc := range map[string]struct {
		key  cryptossh.PublicKey
		want bool
	}{"known": {server.PublicKey(), true}, "changed": {other.PublicKey(), false}} {
		t.Run(name, func(t *testing.T) {
			known := filepath.Join(t.TempDir(), "known_hosts")
			if err := os.WriteFile(known, []byte(knownhosts.Line([]string{fmt.Sprintf("[127.0.0.1]:%d", port)}, tc.key)+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("SSH_KNOWN_HOSTS", "/dev/null")
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			session, err := Open(ctx, Target{Address: "127.0.0.1", User: "test", Port: port, KnownHosts: known})
			if err == nil {
				session.Close()
			}
			if (err == nil) != tc.want {
				t.Fatalf("connect error = %v, want success %v", err, tc.want)
			}
		})
	}
}

func TestOpenNeedsKnownHostsAndAgent(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	if _, err := Open(t.Context(), Target{KnownHosts: "missing"}); err == nil || !strings.Contains(err.Error(), "known_hosts") {
		t.Fatal(err)
	}
	known := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(known, []byte("host key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), Target{KnownHosts: known}); err == nil || !strings.Contains(err.Error(), "agent") {
		t.Fatal(err)
	}
}

func TestRunReportsStderrButNotInput(t *testing.T) {
	mock := rigtest.NewMockRunner()
	const secret = "private-upload-data"
	mock.AddCommand(rigtest.Equal("fail"), func(a *rigtest.A) error {
		if got, err := io.ReadAll(a.Stdin); err != nil || string(got) != secret {
			t.Errorf("stdin = %q, %v", got, err)
		}
		_, _ = io.WriteString(a.Stdout, "output")
		_, _ = io.WriteString(a.Stderr, "first\nno space left\n")
		return errors.New("exit status 1")
	})
	mock.AddCommand(rigtest.Equal("hang"), func(a *rigtest.A) error {
		<-a.Ctx.Done()
		return a.Ctx.Err()
	})
	client, err := rig.NewClient(rig.WithConnection(mock.MockConnection), rig.WithRunner(mock))
	if err != nil {
		t.Fatal(err)
	}
	released := 0
	session, err := connect(t.Context(), client, func() { released++ })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.Run(t.Context(), "fail", []byte(secret)); err == nil || err.Error() != "no space left" {
		t.Fatalf("error = %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := session.Run(ctx, "hang", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v", err)
	}
	session.Close()
	session.Close()
	if released != 1 {
		t.Fatalf("released %d times", released)
	}
}
