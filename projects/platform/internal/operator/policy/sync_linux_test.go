package policy

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
	"github.com/sphr2k/platform/projects/platform/internal/operator/resources"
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

func TestAuditSyncHandsOverThePolicy(t *testing.T) {
	id := uuid.New()
	object := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"mode": "audit", "templates": map[string]any{}, "signers": map[string]any{}}}}
	object.SetName("default")
	object.SetGeneration(3)
	object.SetUID("first")
	valid, err := snapshot(Images, object)
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		unconfirmed bool
		problem     string
		agent       uuid.UUID
		cached      bool
		// answer changes what the agent confirms.
		answer func(*protocol.Status)
		sent   int
		done   bool
		fails  bool
	}{
		"new policy":            {agent: id, sent: 1, done: true},
		"already cached":        {agent: id, cached: true, done: true},
		"unconfirmed boot":      {agent: id, unconfirmed: true},
		"policy with problem":   {agent: id, problem: "invalid"},
		"agent of other boot":   {agent: uuid.New(), fails: true},
		"restart in between":    {agent: id, sent: 1, fails: true, answer: func(s *protocol.Status) { s.BootID = uuid.New() }},
		"other revision cached": {agent: id, sent: 1, fails: true, answer: func(s *protocol.Status) { s.Cached.Generation-- }},
	} {
		t.Run(name, func(t *testing.T) {
			store := resources.NewState()
			boot, policy := resources.NewBoot("node"), resources.NewPolicy(Images)
			boot.TypedSpec().BootID, boot.TypedSpec().Confirmed = id.String(), !test.unconfirmed
			*policy.TypedSpec() = valid
			policy.TypedSpec().Problem = test.problem
			if err := store.Create(t.Context(), boot); err != nil {
				t.Fatal(err)
			}
			if err := store.Create(t.Context(), policy); err != nil {
				t.Fatal(err)
			}
			want := imageguard.Revision{Generation: valid.Generation, Digest: valid.Digest}
			host := protocol.Status{BootID: test.agent}
			if test.cached {
				host.Cached = want
			}
			sent := 0
			c := &AuditSync{
				Node:    "node",
				Observe: func(context.Context) (protocol.Status, error) { return host, nil },
				Cache: func(_ context.Context, s imageguard.Snapshot) (protocol.Status, error) {
					sent++
					answer := protocol.Status{BootID: host.BootID, Cached: s.Revision}
					if test.answer != nil {
						test.answer(&answer)
					}
					return answer, nil
				},
			}
			got, err := c.sync(t.Context(), store, zap.NewNop())
			if (err != nil) != test.fails || sent != test.sent || (got == want) != test.done {
				t.Fatalf("revision %v, error %v, sent %d times", got, err, sent)
			}
		})
	}
}
