// Command platform-operator checks the local agent against its Kubernetes Node.
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/operator/observer"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	core "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
)

func main() {
	name := os.Getenv("NODE_NAME")
	if name == "" {
		log.Fatal("NODE_NAME is required")
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		log.Fatal(err)
	}
	cfg.Timeout = 10 * time.Second
	client, err := core.NewForConfig(cfg)
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	previous := ""
	for {
		result := "boot identity confirmed"
		host, err := protocol.Observe(ctx, protocol.Socket)
		if err == nil {
			node, getErr := client.Nodes().Get(ctx, name, metav1.GetOptions{})
			err = getErr
			if err == nil {
				err = observer.CheckBoot(node, host)
			}
		}
		if err != nil {
			result = err.Error()
		}
		if previous != result {
			log.Print(result)
			previous = result
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
