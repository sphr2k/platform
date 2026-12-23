package main

import (
	"context"
	"encoding/json"
	"github.com/sphr2k/platform/projects/platform/internal/agent/verify"
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
	"io"
	"os"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/agent/identity"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// Identity resolution is local. Verification can contact public registries.
func inspectIdentity(id string, audit bool) error {
	var snapshot imageguard.Snapshot
	if audit {
		var err error
		snapshot, err = imageguard.Load(policyPath)
		if err != nil {
			return err
		}
	}
	return inspectWithPolicy(id, snapshot, os.Stdout)
}
func containerd() (*grpc.ClientConn, error) {
	return grpc.NewClient("unix:///run/k3s/containerd/containerd.sock", grpc.WithTransportCredentials(insecure.NewCredentials()))
}

// check verifies an image against the policy and prefers the cached evidence.
func check(ctx context.Context, snapshot imageguard.Snapshot, img identity.Image) (string, error) {
	policy, err := imageguard.Compile(snapshot.Spec)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	verifier, err := verify.New(ctx, "/var/lib/rancher/platform-agent/trust")
	if err != nil {
		return "", err
	}
	return verifier.CheckCached(ctx, policy, img.Repository, img.Digest)
}

func inspectWithPolicy(id string, snapshot imageguard.Snapshot, out io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := containerd()
	if err != nil {
		return err
	}
	defer conn.Close()
	img, err := identity.Resolve(ctx, conn, id)
	if err != nil {
		return err
	}
	if snapshot.UID == "" {
		return json.NewEncoder(out).Encode(img)
	}
	decision, err := check(context.Background(), snapshot, img)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		Image    identity.Image
		Policy   string
		Decision string
	}{img, snapshot.Digest, decision})
}
