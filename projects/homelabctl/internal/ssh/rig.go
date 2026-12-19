package ssh

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	rig "github.com/k0sproject/rig/v2"
	"github.com/k0sproject/rig/v2/cmd"
	rigssh "github.com/k0sproject/rig/v2/protocol/ssh"
	"github.com/k0sproject/rig/v2/protocol/ssh/hostkey"
	"github.com/k0sproject/rig/v2/sshconfig"
	cryptossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Rig otherwise re-reads SSH_KNOWN_HOSTS during connection setup, overriding
// per-client precedence. Resolve it in rigConfig instead, once per client. This
// hook is installed at initialization, before any concurrent connections.
func init() {
	hostkey.KnownHostsPathFromEnv = func() (string, bool) { return "", false }
}

// rigConfig maps the same authentication and trust policy used by every homelabctl
// host caller. Host-specific ~/.ssh/config is deliberately not applied: the
// declaration controls user/port and the legacy native transport ignored it.
func (c *Client) rigConfig(host, user string) (rigssh.Config, func(), error) {
	if user == "" {
		user = c.User
	}
	if user == "" {
		return rigssh.Config{}, nil, fmt.Errorf("ssh user is empty")
	}
	auth, cleanup, err := c.authMethods()
	if err != nil {
		return rigssh.Config{}, nil, err
	}
	knownHosts := c.KnownHosts
	if knownHosts == "" {
		knownHosts = os.Getenv("SSH_KNOWN_HOSTS")
	}
	opts := sshconfig.OptionArguments{"StrictHostKeyChecking": "no", "UserKnownHostsFile": "none", "GlobalKnownHostsFile": "/dev/null"}
	if !c.IgnoreHostKey && knownHosts != "" {
		opts["StrictHostKeyChecking"] = "yes"
		opts["UserKnownHostsFile"] = knownHosts
	}
	if c.DialTimeout > 0 {
		secs := int((c.DialTimeout + time.Second - 1) / time.Second)
		opts["ConnectTimeout"] = secs
	}
	port := c.Port
	if port == 0 {
		port = 22
	}
	return rigssh.Config{
		Address: host, User: user, Port: port, AuthMethods: auth,
		IgnoreSSHConfig: true, SSHConfigOptions: opts,
	}, cleanup, nil
}

func (c *Client) authMethods() ([]cryptossh.AuthMethod, func(), error) {
	cleanup := func() {}
	agentSigners, closeFn, err := agentAuth()
	if c.AgentOnly {
		if err != nil || agentSigners == nil {
			return nil, cleanup, fmt.Errorf("SSH agent required")
		}
		return []cryptossh.AuthMethod{cryptossh.PublicKeysCallback(agentSigners)}, closeFn, nil
	}
	if err == nil && agentSigners != nil {
		cleanup = closeFn
	}
	var files []cryptossh.Signer
	if len(c.PrivateKey) > 0 {
		signer, err := cryptossh.ParsePrivateKey(c.PrivateKey)
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("parse ssh private key: %w", err)
		}
		files = append(files, signer)
	} else if signer := matchingFileAuth(c.PublicKey); signer != nil {
		files = append(files, signer)
	}
	files = append(files, defaultFileAuth()...)
	if agentSigners == nil && len(files) == 0 {
		cleanup()
		return nil, nil, fmt.Errorf("no SSH identity available (agent or configured key)")
	}
	// crypto/ssh tries each authentication method name only once. Combine all
	// permitted public keys in one method so an empty or rejecting agent does not
	// prevent the explicitly selected and default file keys from being tried.
	method := cryptossh.PublicKeysCallback(func() ([]cryptossh.Signer, error) {
		var all []cryptossh.Signer
		if agentSigners != nil {
			if signers, err := agentSigners(); err == nil {
				all = append(all, signers...)
			}
		}
		all = append(all, files...)
		return all, nil
	})
	return []cryptossh.AuthMethod{method}, cleanup, nil
}

// Rig opens one Rig-managed connection. Call the returned cleanup function on
// every path (including failures); cancellation is handled by the caller.
func (c *Client) Rig(ctx context.Context, host, user string) (*rig.Client, func(), error) {
	if c.open != nil {
		return c.open(ctx, host, user)
	}
	cfg, releaseAuth, err := c.rigConfig(host, user)
	if err != nil {
		return nil, func() {}, err
	}
	conn, err := rigssh.NewConnection(cfg)
	if err != nil {
		releaseAuth()
		return nil, func() {}, err
	}
	client, err := rig.NewClient(rig.WithConnection(conn), rig.WithRetry(false))
	if err != nil {
		releaseAuth()
		return nil, func() {}, err
	}
	var once sync.Once
	cleanup := func() { once.Do(func() { client.Disconnect(); releaseAuth() }) }
	stop := context.AfterFunc(ctx, cleanup)
	if err = client.Connect(ctx); err != nil {
		stop()
		cleanup()
		return nil, func() {}, err
	}
	return client, func() { stop(); cleanup() }, nil
}

// Run executes a command through Rig, with optional opaque stdin. Keep stderr
// available to cloud-init parsing even on nonzero exits, as CombinedOutput did.
func (c *Client) Run(ctx context.Context, host, user, command string, stdin []byte, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client, cleanup, err := c.Rig(ctx, host, user)
	if err != nil {
		return "", err
	}
	defer cleanup()
	var stdout, stderr synchronizedBuffer
	opts := []cmd.ExecOption{cmd.Stdout(&stdout), cmd.Stderr(&stderr)}
	if stdin != nil {
		opts = append(opts, cmd.Stdin(bytes.NewReader(stdin)))
	}
	err = client.ExecContext(ctx, command, opts...)
	return stdout.String() + stderr.String(), err
}
func (c *Client) run(ctx context.Context, host, user, command string, timeout time.Duration) ([]byte, error) {
	out, err := c.Run(ctx, host, user, command, nil, timeout)
	return []byte(out), err
}

func matchingFileAuth(publicKey string) cryptossh.Signer {
	wanted, _, _, _, err := cryptossh.ParseAuthorizedKey([]byte(publicKey))
	if err != nil {
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	entries, err := os.ReadDir(filepath.Join(home, ".ssh"))
	if err != nil {
		return nil
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasSuffix(entry.Name(), ".pub") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(home, ".ssh", entry.Name()))
		if err != nil {
			continue
		}
		signer, err := cryptossh.ParsePrivateKey(data)
		if err == nil && bytes.Equal(signer.PublicKey().Marshal(), wanted.Marshal()) {
			return signer
		}
	}
	return nil
}
func agentAuth() (func() ([]cryptossh.Signer, error), func(), error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, nil, nil
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, nil, fmt.Errorf("ssh agent %s: %w", sock, err)
	}
	return agent.NewClient(conn).Signers, func() { _ = conn.Close() }, nil
}
func defaultFileAuth() []cryptossh.Signer {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var methods []cryptossh.Signer
	for _, name := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
		data, err := os.ReadFile(filepath.Join(home, ".ssh", name))
		if err != nil {
			continue
		}
		signer, err := cryptossh.ParsePrivateKey(data)
		if err != nil {
			continue
		}
		methods = append(methods, signer)
	}
	return methods
}

// Rig can return on cancellation before the remote output copier exits.
// Synchronize snapshots with any writes still in flight.
type synchronizedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *synchronizedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

func (b *synchronizedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}
