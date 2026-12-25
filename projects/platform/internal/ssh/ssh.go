// Package ssh maps operator host configuration to Rig.
package ssh

import (
	"context"

	"time"

	rig "github.com/k0sproject/rig/v2"
)

// Client uses Rig for bounded SSH commands with an explicit host-key policy.
type Client struct {
	Port          int
	User          string
	PrivateKey    []byte
	PublicKey     string
	KnownHosts    string
	IgnoreHostKey bool
	AgentOnly     bool
	DialTimeout   time.Duration
	// open is a test seam for the Rig connection, not a second transport.
	open func(context.Context, string, string) (*rig.Client, func(), error)
}
