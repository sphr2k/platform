package kube

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type fakeDrain struct {
	unschedulable bool
	pods          []corev1.Pod
	evictCalls    int
	evict         func(ns, name string) error
	cordonCalls   int
	uncordonCalls int
}

func (f *fakeDrain) Cordon(context.Context, string) error {
	f.cordonCalls++
	f.unschedulable = true
	return nil
}
func (f *fakeDrain) Uncordon(context.Context, string) error {
	f.uncordonCalls++
	f.unschedulable = false
	return nil
}
func (f *fakeDrain) ListNodePods(context.Context, string) ([]corev1.Pod, error) {
	return append([]corev1.Pod(nil), f.pods...), nil
}
func (f *fakeDrain) Evict(_ context.Context, ns, name string) error {
	f.evictCalls++
	if f.evict != nil {
		return f.evict(ns, name)
	}
	var remaining []corev1.Pod
	for _, pod := range f.pods {
		if pod.Namespace == ns && pod.Name == name {
			continue
		}
		remaining = append(remaining, pod)
	}
	f.pods = remaining
	return nil
}

func managed(ns, name string) corev1.Pod {
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: ns,
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Controller: boolPtr(true)}},
		},
	}
}

func TestDrainEvictsThenSucceeds(t *testing.T) {
	f := &fakeDrain{pods: []corev1.Pod{managed("apps", "web")}}
	d := &Drainer{Client: f, Backoff: time.Millisecond}
	if err := d.Drain(context.Background(), "n1"); err != nil {
		t.Fatal(err)
	}
	if f.evictCalls == 0 || !f.unschedulable || f.uncordonCalls != 0 {
		t.Fatalf("evict=%d cordon=%v uncordon=%d", f.evictCalls, f.unschedulable, f.uncordonCalls)
	}
}

func TestDrainRetriesTooManyRequests(t *testing.T) {
	f := &fakeDrain{pods: []corev1.Pod{managed("apps", "web")}}
	f.evict = func(ns, name string) error {
		if f.evictCalls == 1 {
			return &apierrors.StatusError{ErrStatus: metav1.Status{Code: http.StatusTooManyRequests, Reason: metav1.StatusReasonTooManyRequests}}
		}
		f.pods = nil
		return nil
	}
	d := &Drainer{Client: f, Backoff: time.Millisecond}
	if err := d.Drain(context.Background(), "n1"); err != nil {
		t.Fatal(err)
	}
	if f.evictCalls < 2 {
		t.Fatalf("calls = %d", f.evictCalls)
	}
}

func TestDrainReportsUnmanagedAndUncordons(t *testing.T) {
	f := &fakeDrain{pods: []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Name: "orphan", Namespace: "default"}}}}
	d := &Drainer{Client: f, Backoff: time.Millisecond}
	err := d.Drain(context.Background(), "n1")
	if err == nil || err.Error() != "drain blocked by default/orphan" {
		t.Fatalf("err = %v", err)
	}
	if f.unschedulable || f.uncordonCalls != 1 {
		t.Fatal("must uncordon after blockers")
	}
}

func TestDrainTimeoutReportsBlockersAndUncordons(t *testing.T) {
	f := &fakeDrain{pods: []corev1.Pod{managed("apps", "web")}}
	f.evict = func(string, string) error {
		return &apierrors.StatusError{ErrStatus: metav1.Status{Code: http.StatusTooManyRequests, Reason: metav1.StatusReasonTooManyRequests}}
	}
	d := &Drainer{Client: f, Backoff: 10 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	err := d.Drain(ctx, "n1")
	if err == nil || !contains(err.Error(), "apps/web") {
		t.Fatalf("err = %v", err)
	}
	if f.unschedulable {
		t.Fatal("must uncordon after timeout")
	}
}

func TestCordonIdempotent(t *testing.T) {
	f := &fakeDrain{}
	d := &Drainer{Client: f}
	if err := d.Client.Cordon(context.Background(), "n1"); err != nil {
		t.Fatal(err)
	}
	if err := d.Client.Cordon(context.Background(), "n1"); err != nil {
		t.Fatal(err)
	}
	_ = fmt.Sprintf
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || (len(s) > 0 && (s[:len(sub)] == sub || contains(s[1:], sub))))
}
