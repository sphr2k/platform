package visibility

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

type fakeRuntime struct {
	policy             *unstructured.Unstructured
	suspended          bool
	suspendCalls       int
	updateCalls        int
	waitPolicyCalls    int
	resumeCalls        int
	waitAppCalls       int
	updateErr          error
	waitPolicyErr      error
	applicationHealthy error
}

func (f *fakeRuntime) GetPolicy(context.Context, Target) (*unstructured.Unstructured, error) {
	if f.policy == nil {
		return nil, errors.New("missing")
	}
	return f.policy.DeepCopy(), nil
}
func (f *fakeRuntime) SuspendApplication(_ context.Context, _ string, _ time.Time, _, _ string) error {
	f.suspendCalls++
	f.suspended = true
	return nil
}
func (f *fakeRuntime) ApplicationSuspended(context.Context, string) (bool, error) {
	return f.suspended, nil
}
func (f *fakeRuntime) UpdatePolicy(_ context.Context, policy *unstructured.Unstructured) error {
	f.updateCalls++
	if f.updateErr == nil {
		f.policy = policy.DeepCopy()
	}
	return f.updateErr
}
func (f *fakeRuntime) WaitPolicyRealized(context.Context, Target, int, bool, time.Duration) error {
	f.waitPolicyCalls++
	return f.waitPolicyErr
}
func (f *fakeRuntime) ResumeApplication(context.Context, string) error {
	f.resumeCalls++
	f.suspended = false
	return nil
}
func (f *fakeRuntime) WaitApplicationHealthy(context.Context, string, time.Duration) error {
	f.waitAppCalls++
	return f.applicationHealthy
}

func TestManagerStartOrdersBoundedMutation(t *testing.T) {
	fake := &fakeRuntime{policy: testPolicy()}
	now := time.Date(2026, 9, 23, 12, 0, 0, 0, time.UTC)
	manager := Manager{Runtime: fake, Now: func() time.Time { return now }}

	session, err := manager.Start(context.Background(), Target{Namespace: "media", Workload: "sonarr"}, 8088, 15*time.Minute, "jan")
	if err != nil {
		t.Fatal(err)
	}
	if !session.Active || session.Noop {
		t.Fatalf("unexpected session: %#v", session)
	}
	if session.Application != "sonarr" || !session.ExpiresAt.Equal(now.Add(15*time.Minute)) {
		t.Fatalf("unexpected session metadata: %#v", session)
	}
	if fake.suspendCalls != 1 || fake.updateCalls != 1 || fake.waitPolicyCalls != 1 {
		t.Fatalf("unexpected calls: suspend=%d update=%d wait=%d", fake.suspendCalls, fake.updateCalls, fake.waitPolicyCalls)
	}
	if !fake.suspended {
		t.Fatal("application should remain suspended while session is active")
	}
}

func TestManagerStartDoesNotSuspendAlreadyObservablePort(t *testing.T) {
	policy := testPolicy()
	upgraded, err := AddHTTPVisibility(policy, 8088)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeRuntime{policy: upgraded.Policy}
	manager := Manager{Runtime: fake}

	session, err := manager.Start(context.Background(), Target{Namespace: "media", Workload: "sonarr"}, 8088, 15*time.Minute, "jan")
	if err != nil {
		t.Fatal(err)
	}
	if !session.Noop || session.Active {
		t.Fatalf("unexpected session: %#v", session)
	}
	if fake.suspendCalls != 0 || fake.updateCalls != 0 {
		t.Fatal("already-observable port must not create runtime drift")
	}
}

func TestManagerRejectsDurationBeyondAutosyncTTL(t *testing.T) {
	fake := &fakeRuntime{policy: testPolicy()}
	_, err := (Manager{Runtime: fake}).Start(context.Background(), Target{Namespace: "media", Workload: "sonarr"}, 8088, time.Hour+time.Second, "jan")
	if err == nil || !strings.Contains(err.Error(), "one hour") {
		t.Fatalf("unexpected error: %v", err)
	}
	if fake.suspendCalls != 0 || fake.updateCalls != 0 {
		t.Fatal("invalid duration must fail before changing live state")
	}
}

func TestManagerStartResumesArgoWhenMutationFails(t *testing.T) {
	fake := &fakeRuntime{policy: testPolicy(), updateErr: errors.New("boom")}
	manager := Manager{Runtime: fake}

	_, err := manager.Start(context.Background(), Target{Namespace: "media", Workload: "sonarr"}, 8088, 15*time.Minute, "jan")
	if err == nil || !strings.Contains(err.Error(), "enable L7 visibility") {
		t.Fatalf("unexpected error: %v", err)
	}
	if fake.resumeCalls != 1 || fake.suspended {
		t.Fatal("failed mutation must immediately resume Argo")
	}
}

func TestManagerStartResumesArgoWhenRealizationFails(t *testing.T) {
	fake := &fakeRuntime{policy: testPolicy(), waitPolicyErr: errors.New("timeout")}
	manager := Manager{Runtime: fake}

	_, err := manager.Start(context.Background(), Target{Namespace: "media", Workload: "sonarr"}, 8088, 15*time.Minute, "jan")
	if err == nil || !strings.Contains(err.Error(), "realization") {
		t.Fatalf("unexpected error: %v", err)
	}
	if fake.resumeCalls != 1 || fake.suspended {
		t.Fatal("failed realization must resume Argo")
	}
}

func TestManagerStopRestoresThroughArgoThenWaitsForCilium(t *testing.T) {
	fake := &fakeRuntime{policy: testPolicy(), suspended: true}
	manager := Manager{Runtime: fake}
	session := Session{
		Target:      Target{Namespace: "media", Workload: "sonarr"},
		Port:        8088,
		Application: "sonarr",
		Active:      true,
	}

	if err := manager.Stop(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	if fake.resumeCalls != 1 || fake.waitAppCalls != 1 || fake.waitPolicyCalls != 1 {
		t.Fatalf("unexpected calls: resume=%d appwait=%d policywait=%d", fake.resumeCalls, fake.waitAppCalls, fake.waitPolicyCalls)
	}
}
