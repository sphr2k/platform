package main

import (
	"context"
	"encoding/json"
	"os"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/agent/identity"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// inspectIdentity uses only local containerd metadata and content.
func inspectIdentity(id string) error {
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
	return json.NewEncoder(os.Stdout).Encode(img)
}
