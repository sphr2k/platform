package main

import (
	"context"
	"encoding/json"
	"github.com/sphr2k/platform/projects/platform/internal/agent/verify"
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
	"os"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/agent/identity"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// Identity resolution is local. Only the explicit audit command contacts registries.
func inspectIdentity(id string, audit bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := grpc.NewClient("unix:///run/k3s/containerd/containerd.sock", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer conn.Close()
	img, err := identity.Resolve(ctx, conn, id)
	if err != nil {
		return err
	}
	if !audit {
		return json.NewEncoder(os.Stdout).Encode(img)
	}
	snapshot, err := imageguard.Load("/var/lib/rancher/platform-agent/imageguard.json")
	if err != nil {
		return err
	}
	policy, err := imageguard.Compile(snapshot.Spec)
	if err != nil {
		return err
	}
	auditCtx, stop := context.WithTimeout(context.Background(), 45*time.Second)
	defer stop()
	verifier, err := verify.New(auditCtx, "/var/lib/rancher/platform-agent/trust")
	if err != nil {
		return err
	}
	decision, err := verifier.Check(auditCtx, policy, img.Repository, img.Digest)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Image    identity.Image
		Policy   string
		Decision string
	}{img, snapshot.Digest, decision})
}
