package policy

import (
	"testing"

	"github.com/google/uuid"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

func TestAuditSyncLogsObservationOnChange(t *testing.T) {
	core, logs := observer.New(zap.InfoLevel)
	c, log := &AuditSync{Node: "node"}, zap.New(core)
	host := protocol.Status{BootID: uuid.New()}
	check := func(name string, want int) {
		t.Helper()
		for range 3 {
			c.observed(host, log)
		}
		if got := len(logs.TakeAll()); got != want {
			t.Fatalf("%s: logged %d times, want %d", name, got, want)
		}
	}
	check("first", 1)
	host.Mode = "audit"
	check("mode", 1)
	host.Connected = true
	check("connected", 1)
	host.Cached = imageguard.Revision{Generation: 1, Digest: "sha256:a"}
	check("cached", 1)
	host.Failure = "denied"
	check("failure", 1)
	host.Failure = ""
	check("failure cleared", 1)
	host.Version = "v2"
	check("version", 0)
}
