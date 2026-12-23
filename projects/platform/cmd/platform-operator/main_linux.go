// Command platform-operator checks the local agent against its Kubernetes Node.
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/sphr2k/platform/projects/platform/internal/buildinfo"
	"github.com/sphr2k/platform/projects/platform/internal/operator/runtime"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	core "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
)

// Set by release builds.
var (
	version        = "dev"
	sourceRevision = "unknown"
)

func main() {
	if buildinfo.Print(os.Stdout, "platform-operator", version, sourceRevision, os.Args[1:]) {
		return
	}
	name := os.Getenv("NODE_NAME")
	if name == "" {
		log.Fatal("NODE_NAME is required")
	}
	// Warnings appear as events of this pod.
	pod := &corev1.ObjectReference{APIVersion: "v1", Kind: "Pod", Namespace: os.Getenv("POD_NAMESPACE"), Name: os.Getenv("POD_NAME"), UID: types.UID(os.Getenv("POD_UID"))}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		log.Fatal(err)
	}

	client, err := core.NewForConfig(cfg)
	if err != nil {
		log.Fatal(err)
	}
	policies, err := dynamic.NewForConfig(cfg)
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := runtime.Run(ctx, client, policies, name, version, pod); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}
