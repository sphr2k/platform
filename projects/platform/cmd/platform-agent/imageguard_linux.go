package main

import (
	"context"
	"encoding/json"
	"os"

	"github.com/sphr2k/platform/projects/platform/internal/agent/guard"
	"github.com/sphr2k/platform/projects/platform/internal/agent/identity"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

// ImageGuard on a k3s node.
var (
	containerd = identity.Containerd{Socket: "/run/k3s/containerd/containerd.sock"}
	k3s        = guard.Guard{Dir: "/var/lib/rancher/platform-agent", Failure: protocol.LastFailure, Registries: "/etc/platform-agent/registries.yaml", Resolver: containerd}
)

// inspectIdentity resolves a container on a k3s node. An audit also verifies
// its image, which can contact public registries.
func inspectIdentity(id string, audit bool) error {
	ctx := context.Background()
	var result any
	var err error
	if audit {
		snapshot, e := k3s.Policy()
		if e != nil {
			return e
		}
		result, err = k3s.Audit(ctx, id, snapshot)
	} else {
		result, err = containerd.Resolve(ctx, id)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
