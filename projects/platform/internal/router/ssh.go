package router

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"time"

	"github.com/k0sproject/rig/v2/protocol/ssh/hostkey"
	"golang.org/x/crypto/ssh"
)

// connection holds what a login on the router takes. LCOS closes the connection
// after one command, so each command gets its own. Rig cannot do this: it spends
// that command on a check for Windows.
type connection struct {
	address string
	config  *ssh.ClientConfig
}

func newConnection(address, user, password, knownHosts string) (*connection, error) {
	check, err := hostkey.KnownHostsReadOnlyFileCallback(knownHosts, false)
	if err != nil {
		return nil, fmt.Errorf("a known_hosts file with the verified host key is required: %w", err)
	}
	return &connection{net.JoinHostPort(address, "22"), &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{ssh.Password(password)}, HostKeyCallback: check,
	}}, nil
}

// run executes one command. LCOS repeats a rejected command, which may hold a
// key, so the error carries only the exit status.
func (c *connection) run(ctx context.Context, command string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tcp, err := (&net.Dialer{}).DialContext(ctx, "tcp", c.address)
	if err != nil {
		return "", fmt.Errorf("no SSH connection to the router: %w", err)
	}
	defer tcp.Close()
	defer context.AfterFunc(ctx, func() { tcp.Close() })()
	handshake, channels, requests, err := ssh.NewClientConn(tcp, c.address, c.config)
	if err != nil {
		return "", fmt.Errorf("no SSH connection to the router: %w", err)
	}
	client := ssh.NewClient(handshake, channels, requests)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	var stdout bytes.Buffer
	session.Stdout = &stdout
	if err := session.Run(command); err != nil {
		return "", fmt.Errorf("the router rejected the command: %w", err)
	}
	return stdout.String(), nil
}
