package visibility

import (
	"context"
	"errors"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Runtime is the live-cluster boundary for bounded visibility sessions.
// The orchestration is unit-testable independently from Kubernetes/Cilium mechanics.
type Runtime interface {
	GetPolicy(context.Context, Target) (*unstructured.Unstructured, error)
	SuspendApplication(context.Context, string, time.Time, string, string) error
	ApplicationSuspended(context.Context, string) (bool, error)
	UpdatePolicy(context.Context, *unstructured.Unstructured) error
	WaitPolicyRealized(context.Context, Target, int, bool, time.Duration) error
	ResumeApplication(context.Context, string) error
	WaitApplicationHealthy(context.Context, string, time.Duration) error
}

// Session describes one active bounded visibility session.
type Session struct {
	Target      Target
	Port        int
	Application string
	ExpiresAt   time.Time
	Active      bool
	Noop        bool
}

// Manager coordinates the safe ordering around the runtime boundary.
type Manager struct {
	Runtime Runtime
	Now     func() time.Time
	Wait    time.Duration
}

// Start enables bounded HTTP visibility for one existing managed TCP rule.
func (m Manager) Start(ctx context.Context, target Target, port int, duration time.Duration, actor string) (Session, error) {
	if m.Runtime == nil {
		return Session{}, fmt.Errorf("visibility runtime is not configured")
	}
	if duration <= 0 {
		return Session{}, fmt.Errorf("visibility duration must be positive")
	}
	if duration > time.Hour {
		return Session{}, fmt.Errorf("visibility duration must not exceed one hour")
	}
	if actor == "" {
		actor = "platformctl"
	}
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	wait := m.Wait
	if wait <= 0 {
		wait = 2 * time.Minute
	}

	policy, err := m.Runtime.GetPolicy(ctx, target)
	if err != nil {
		return Session{}, fmt.Errorf("get Cilium policy: %w", err)
	}
	app, err := OwningApplication(policy)
	if err != nil {
		return Session{}, err
	}
	upgrade, err := AddHTTPVisibility(policy, port)
	if err != nil {
		return Session{}, err
	}

	expiresAt := now().UTC().Add(duration)
	session := Session{
		Target:      target,
		Port:        port,
		Application: app,
		ExpiresAt:   expiresAt,
	}
	if upgrade.AlreadyObservable {
		session.Noop = true
		return session, nil
	}

	reason := fmt.Sprintf("platformctl L7 visibility %s/%s:%d", target.Namespace, target.Workload, port)
	if err := m.Runtime.SuspendApplication(ctx, app, expiresAt, actor, reason); err != nil {
		return Session{}, fmt.Errorf("suspend Argo Application %s: %w", app, err)
	}
	suspended, err := m.Runtime.ApplicationSuspended(ctx, app)
	if err != nil {
		resumeErr := m.resumeAfterFailure(app)
		return Session{}, errors.Join(fmt.Errorf("verify Argo Application %s suspension: %w", app, err), resumeErr)
	}
	if !suspended {
		resumeErr := m.resumeAfterFailure(app)
		return Session{}, errors.Join(fmt.Errorf("Argo Application %s did not enter suspended autosync state", app), resumeErr)
	}

	if err := m.Runtime.UpdatePolicy(ctx, upgrade.Policy); err != nil {
		resumeErr := m.resumeAfterFailure(app)
		return Session{}, errors.Join(fmt.Errorf("enable L7 visibility: %w", err), resumeErr)
	}
	if err := m.Runtime.WaitPolicyRealized(ctx, target, port, true, wait); err != nil {
		resumeErr := m.resumeAfterFailure(app)
		return Session{}, errors.Join(fmt.Errorf("wait for Cilium L7 policy realization: %w", err), resumeErr)
	}

	session.Active = true
	return session, nil
}

func (m Manager) resumeAfterFailure(application string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := m.Runtime.ResumeApplication(ctx, application); err != nil {
		return fmt.Errorf("resume Argo Application %s after failed activation: %w", application, err)
	}
	return nil
}

// Stop ends a session by restoring normal Argo reconciliation. It never writes a
// locally reconstructed copy of the old CNP.
func (m Manager) Stop(ctx context.Context, session Session) error {
	if m.Runtime == nil {
		return fmt.Errorf("visibility runtime is not configured")
	}
	if session.Noop {
		return nil
	}
	wait := m.Wait
	if wait <= 0 {
		wait = 2 * time.Minute
	}
	if err := m.Runtime.ResumeApplication(ctx, session.Application); err != nil {
		return fmt.Errorf("resume Argo Application %s: %w", session.Application, err)
	}
	if err := m.Runtime.WaitApplicationHealthy(ctx, session.Application, wait); err != nil {
		return fmt.Errorf("wait for Argo Application %s reconciliation: %w", session.Application, err)
	}
	if err := m.Runtime.WaitPolicyRealized(ctx, session.Target, session.Port, false, wait); err != nil {
		return fmt.Errorf("wait for restored Cilium policy realization: %w", err)
	}
	return nil
}
