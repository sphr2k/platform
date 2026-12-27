package ssh

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync/atomic"

	rig "github.com/k0sproject/rig/v2"
	"github.com/k0sproject/rig/v2/cmd"
	"github.com/k0sproject/rig/v2/protocol"
	"github.com/k0sproject/rig/v2/protocol/ssh/hostkey"
	cryptossh "golang.org/x/crypto/ssh"
)

// OpenLCOS connects to a LANCOM router with a password.
func OpenLCOS(ctx context.Context, target Target, password string) (*Session, error) {
	check, err := hostkey.KnownHostsReadOnlyFileCallback(target.KnownHosts, false)
	if err != nil {
		return nil, fmt.Errorf("a known_hosts file with the verified host key is required: %w", err)
	}
	connection := &lcos{address: target.Address, port: target.Port, config: &cryptossh.ClientConfig{
		User: target.User, Auth: []cryptossh.AuthMethod{cryptossh.Password(password)}, HostKeyCallback: check,
	}}
	// The default runner wraps every command in /bin/sh, which LCOS does not have.
	client, err := rig.NewClient(rig.WithConnection(connection), rig.WithRunner(cmd.NewExecutor(connection)), rig.WithRetry(false))
	if err != nil {
		return nil, err
	}
	return connect(ctx, client, func() {})
}

// lcos is a Rig connection to a router that closes its SSH connection after one
// command. The connection of Rig itself spends that command on a check for Windows.
type lcos struct {
	address string
	port    int
	config  *cryptossh.ClientConfig
	// next is the open connection for the first command.
	next atomic.Pointer[cryptossh.Client]
}

func (l *lcos) String() string       { return "lcos" }
func (l *lcos) Protocol() string     { return "SSH" }
func (l *lcos) ProtocolName() string { return "SSH" }
func (l *lcos) IPAddress() string    { return l.address }
func (l *lcos) IsWindows() bool      { return false }
func (l *lcos) IsConnected() bool    { return true }

func (l *lcos) Connect(ctx context.Context) error {
	client, err := l.dial(ctx)
	if err == nil {
		l.next.Store(client)
	}
	return err
}

func (l *lcos) Disconnect() {
	if client := l.next.Swap(nil); client != nil {
		client.Close()
	}
}

func (l *lcos) dial(ctx context.Context) (*cryptossh.Client, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	address := net.JoinHostPort(l.address, strconv.Itoa(l.port))
	tcp, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { tcp.Close() })
	defer stop()
	connection, channels, requests, err := cryptossh.NewClientConn(tcp, address, l.config)
	if err != nil {
		tcp.Close()
		return nil, err
	}
	return cryptossh.NewClient(connection, channels, requests), nil
}

// StartProcess drops stderr, because LCOS repeats a rejected command there and
// the command may hold a key.
func (l *lcos) StartProcess(ctx context.Context, command string, stdin io.Reader, stdout, _ io.Writer) (protocol.Waiter, error) {
	client := l.next.Swap(nil)
	if client == nil {
		var err error
		if client, err = l.dial(ctx); err != nil {
			return nil, err
		}
	}
	session, err := client.NewSession()
	if err != nil {
		client.Close()
		return nil, err
	}
	session.Stdin, session.Stdout = stdin, stdout
	if err := session.Start(command); err != nil {
		client.Close()
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { client.Close() })
	return process{session, func() { stop(); client.Close() }}, nil
}

type process struct {
	session *cryptossh.Session
	end     func()
}

func (p process) Wait() error {
	defer p.end()
	return p.session.Wait()
}
