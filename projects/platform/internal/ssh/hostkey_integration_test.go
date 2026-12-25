package ssh

import (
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
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestRigHostKeySelectionWithRealHandshake(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SSH_AUTH_SOCK", "")
	_, serverKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := cryptossh.NewSignerFromKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := cryptossh.NewSignerFromKey(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	_, clientKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	privateKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	addr := listener.Addr().(*net.TCPAddr)
	config := &cryptossh.ServerConfig{NoClientAuth: true, ServerVersion: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"}
	config.AddHostKey(signer)
	go func() {
		for {
			raw, e := listener.Accept()
			if e != nil {
				return
			}
			go func() {
				conn, channels, requests, e := cryptossh.NewServerConn(raw, config)
				if e != nil {
					_ = raw.Close()
					return
				}
				defer conn.Close()
				go cryptossh.DiscardRequests(requests)
				for ch := range channels {
					_ = ch.Reject(cryptossh.Prohibited, "test")
				}
			}()
		}
	}()
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	bad := filepath.Join(dir, "bad")
	host := fmt.Sprintf("[127.0.0.1]:%d", addr.Port)
	if err := os.WriteFile(good, []byte(knownhosts.Line([]string{host}, signer.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte(knownhosts.Line([]string{host}, other.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, configured, env string
		ignore, want          bool
	}{
		{"explicit overrides environment", good, bad, false, true},
		{"environment cannot broaden explicit trust", bad, good, false, false},
		{"environment used when unspecified", "", good, false, true},
		{"ignore overrides environment", bad, bad, true, true},
		{"empty environment uses explicit", good, "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SSH_KNOWN_HOSTS", tc.env)
			c := &Client{Port: addr.Port, PrivateKey: privateKey, KnownHosts: tc.configured, IgnoreHostKey: tc.ignore}
			cfg, release, err := c.rigConfig("127.0.0.1", "test")
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			conn, err := rigssh.NewConnection(cfg)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			err = conn.Connect(ctx)
			defer conn.Disconnect()
			if (err == nil) != tc.want {
				t.Fatalf("connect error = %v, want success %v", err, tc.want)
			}
		})
	}
}
