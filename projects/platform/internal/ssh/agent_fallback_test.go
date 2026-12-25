package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	rigssh "github.com/k0sproject/rig/v2/protocol/ssh"
	cryptossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestAgentFallsBackToConfiguredKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SSH_KNOWN_HOSTS", "")
	socketDir, err := os.MkdirTemp("/tmp", "hpc-agent-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socket := filepath.Join(socketDir, "a.sock")
	agentListener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer agentListener.Close()
	t.Setenv("SSH_AUTH_SOCK", socket)
	keyring := agent.NewKeyring()
	go func() {
		for {
			conn, err := agentListener.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); _ = agent.ServeAgent(keyring, conn) }()
		}
	}()
	_, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(clientPrivate)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})
	signer, err := cryptossh.NewSignerFromKey(clientPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "selected"), key, 0600); err != nil {
		t.Fatal(err)
	}
	_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := cryptossh.NewSignerFromKey(hostPrivate)
	if err != nil {
		t.Fatal(err)
	}
	server := &cryptossh.ServerConfig{ServerVersion: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", PublicKeyCallback: func(_ cryptossh.ConnMetadata, got cryptossh.PublicKey) (*cryptossh.Permissions, error) {
		if bytes.Equal(got.Marshal(), signer.PublicKey().Marshal()) {
			return nil, nil
		}
		return nil, fmt.Errorf("unknown key")
	}}
	server.AddHostKey(hostSigner)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				conn, chans, reqs, err := cryptossh.NewServerConn(raw, server)
				if err != nil {
					_ = raw.Close()
					return
				}
				defer conn.Close()
				go cryptossh.DiscardRequests(reqs)
				for ch := range chans {
					_ = ch.Reject(cryptossh.Prohibited, "test")
				}
			}()
		}
	}()
	client := &Client{Port: listener.Addr().(*net.TCPAddr).Port, PublicKey: string(cryptossh.MarshalAuthorizedKey(signer.PublicKey())), IgnoreHostKey: true}
	tryConnect := func(t *testing.T) {
		t.Helper()
		cfg, cleanup, err := client.rigConfig("127.0.0.1", "test")
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()
		conn, err := rigssh.NewConnection(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Disconnect()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := conn.Connect(ctx); err != nil {
			t.Fatalf("configured key was not tried: %v", err)
		}
	}
	t.Run("empty agent", tryConnect)
	if err := keyring.Add(agent.AddedKey{PrivateKey: hostPrivate}); err != nil {
		t.Fatal(err)
	}
	t.Run("unaccepted agent key", tryConnect)
}
