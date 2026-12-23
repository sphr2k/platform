package observer

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	cosi "github.com/cosi-project/runtime/pkg/controller/runtime"
	"go.uber.org/zap"

	"github.com/sphr2k/platform/projects/platform/internal/operator/resources"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

func TestAgentVersionWarnsOnLastingDifference(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		version, warnings := "v1", 0
		c := &AgentVersion{Node: "worker", Want: "v2", Warn: func(string) { warnings++ },
			Observe: func(context.Context) (protocol.Status, error) { return protocol.Status{Version: version}, nil }}
		go func() { _ = c.Run(ctx, nil, zap.NewNop()) }()
		time.Sleep(versionGrace - time.Second)
		synctest.Wait()
		if warnings != 0 {
			t.Fatal("warned during a normal update")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if warnings != 1 {
			t.Fatalf("%d warnings after the grace period", warnings)
		}
		version = "v2"
		time.Sleep(2 * versionGrace)
		synctest.Wait()
		if warnings != 1 {
			t.Fatal("warned after convergence")
		}
	})
}

func TestAgentVersionRegisters(t *testing.T) {
	engine, err := cosi.NewRuntime(resources.NewState(), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.RegisterController(&AgentVersion{}); err != nil {
		t.Fatal(err)
	}
}
