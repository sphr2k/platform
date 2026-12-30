// Package ssh runs commands on a host over one Rig connection. It accepts only
// keys from the SSH agent and only host keys from a known_hosts file.
package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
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

const dialTimeout = 10 * time.Second

// Rig otherwise lets SSH_KNOWN_HOSTS override the file of the target.
func init() {
	hostkey.KnownHostsPathFromEnv = func() (string, bool) { return "", false }
}

// Target is a host together with the file that proves its identity.
type Target struct {
	Address, User, KnownHosts string
	Port                      int
}

// Session is an open connection. Its commands may run concurrently.
type Session struct {
	client  *rig.Client
	release func()
}

// Open connects once. The connection ends with Close or with ctx. With jump
// hosts, it goes through the first one that reaches the target.
func Open(ctx context.Context, target Target, jumps ...Target) (*Session, error) {
	if len(jumps) == 0 {
		return open(ctx, target, nil)
	}
	var problems []string
	for _, jump := range jumps {
		session, err := open(ctx, target, &jump)
		if err == nil {
			return session, nil
		}
		problems = append(problems, "through "+jump.Address+": "+err.Error())
	}
	return nil, errors.New(strings.Join(problems, "; "))
}

func open(ctx context.Context, target Target, jump *Target) (*Session, error) {
	config, err := target.config()
	if err != nil {
		return nil, err
	}
	if jump != nil {
		bastion, err := jump.config()
		if err != nil {
			return nil, err
		}
		config.Bastion = &bastion
	}
	keys, release, err := agentKeys()
	if err != nil {
		return nil, err
	}
	config.AuthMethods = keys
	if jump != nil {
		config.Bastion.AuthMethods = keys
	}
	connection, err := rigssh.NewConnection(config)
	if err != nil {
		release()
		return nil, err
	}
	client, err := rig.NewClient(rig.WithConnection(connection), rig.WithRetry(false))
	if err != nil {
		release()
		return nil, err
	}
	return connect(ctx, client, release)
}

func connect(ctx context.Context, client *rig.Client, release func()) (*Session, error) {
	var once sync.Once
	end := func() { once.Do(func() { client.Disconnect(); release() }) }
	stop := context.AfterFunc(ctx, end)
	session := &Session{client: client, release: func() { stop(); end() }}
	if err := client.Connect(ctx); err != nil {
		session.Close()
		return nil, err
	}
	return session, nil
}

func (s *Session) Close() { s.release() }

// Run executes a command with optional opaque input. The error carries the
// last line of stderr. Commands must never print their input.
func (s *Session) Run(ctx context.Context, command string, stdin []byte) (string, error) {
	var stdout, stderr buffer
	options := []cmd.ExecOption{cmd.Stdout(&stdout), cmd.Stderr(&stderr)}
	if stdin != nil {
		options = append(options, cmd.Stdin(bytes.NewReader(stdin)))
	}
	if err := s.client.ExecContext(ctx, command, options...); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
		if last := lines[len(lines)-1]; last != "" {
			return "", errors.New(last)
		}
		return "", errors.New("remote command failed")
	}
	return stdout.String(), nil
}

func agentKeys() ([]cryptossh.AuthMethod, func(), error) {
	socket := os.Getenv("SSH_AUTH_SOCK")
	if socket == "" {
		return nil, nil, errors.New("an SSH agent is required")
	}
	connection, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return nil, nil, fmt.Errorf("SSH agent: %w", err)
	}
	return []cryptossh.AuthMethod{cryptossh.PublicKeysCallback(agent.NewClient(connection).Signers)}, func() { _ = connection.Close() }, nil
}

// config ignores ~/.ssh/config, because the inventory decides user and port.
func (t Target) config() (rigssh.Config, error) {
	info, err := os.Stat(t.KnownHosts)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return rigssh.Config{}, fmt.Errorf("a known_hosts file with the verified host key is required: %s", t.KnownHosts)
	}
	return rigssh.Config{
		Address: t.Address, User: t.User, Port: t.Port, IgnoreSSHConfig: true,
		SSHConfigOptions: sshconfig.OptionArguments{
			"StrictHostKeyChecking": "yes", "UserKnownHostsFile": t.KnownHosts, "GlobalKnownHostsFile": "/dev/null",
			"ConnectTimeout": int(dialTimeout / time.Second),
		},
	}, nil
}

// buffer is synchronized because Rig can return on cancellation before its
// copier has finished.
type buffer struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.String()
}
