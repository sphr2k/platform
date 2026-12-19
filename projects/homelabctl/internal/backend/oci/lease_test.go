package oci

import (
	"context"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestKubernetesLeaseLockerCreatesAndReleasesLease(t *testing.T) {
	client := fake.NewSimpleClientset()
	locker, err := NewKubernetesLeaseLocker(client, "homelab-system", "oci-worker")
	if err != nil {
		t.Fatal(err)
	}
	_, unlock, err := locker.Lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	lease, err := client.CoordinationV1().Leases("homelab-system").Get(context.Background(), "oci-worker", metav1.GetOptions{})
	if err != nil || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity == "" {
		t.Fatalf("lease after acquire = %#v, err=%v", lease, err)
	}
	unlock()
	lease, err = client.CoordinationV1().Leases("homelab-system").Get(context.Background(), "oci-worker", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if lease.Spec.HolderIdentity != nil && *lease.Spec.HolderIdentity != "" {
		t.Fatalf("lease holder after release = %q", *lease.Spec.HolderIdentity)
	}
}

func TestKubernetesLeaseLockerDoesNotStealUnexpiredLease(t *testing.T) {
	now := metav1.NewMicroTime(time.Now().UTC())
	holder := "other-process"
	duration := int32(30)
	lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: "oci-worker", Namespace: "homelab-system"}, Spec: coordinationv1.LeaseSpec{
		HolderIdentity: &holder, LeaseDurationSeconds: &duration, AcquireTime: &now, RenewTime: &now,
	}}
	client := fake.NewSimpleClientset(lease)
	locker, err := NewKubernetesLeaseLocker(client, "homelab-system", "oci-worker")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, _, err := locker.Lock(ctx); err == nil {
		t.Fatal("Lock() acquired a Lease held by another unexpired operation")
	}
	current, err := client.CoordinationV1().Leases("homelab-system").Get(context.Background(), "oci-worker", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if current.Spec.HolderIdentity == nil || *current.Spec.HolderIdentity != holder {
		t.Fatalf("unexpired Lease holder changed to %v", current.Spec.HolderIdentity)
	}
}

func TestKubernetesLeaseLockerReclaimsExpiredLease(t *testing.T) {
	old := metav1.NewMicroTime(time.Now().Add(-time.Hour))
	holder := "abandoned-process"
	duration := int32(30)
	lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: "oci-worker", Namespace: "homelab-system"}, Spec: coordinationv1.LeaseSpec{
		HolderIdentity: &holder, LeaseDurationSeconds: &duration, AcquireTime: &old, RenewTime: &old,
	}}
	client := fake.NewSimpleClientset(lease)
	locker, err := NewKubernetesLeaseLocker(client, "homelab-system", "oci-worker")
	if err != nil {
		t.Fatal(err)
	}
	_, unlock, err := locker.Lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	current, err := client.CoordinationV1().Leases("homelab-system").Get(context.Background(), "oci-worker", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if current.Spec.HolderIdentity == nil || *current.Spec.HolderIdentity == holder {
		t.Fatalf("expired Lease was not reclaimed: holder=%v", current.Spec.HolderIdentity)
	}
}
