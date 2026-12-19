package oci

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"sync"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const defaultLeaseDuration = 30 * time.Second

type KubernetesLeaseLocker struct {
	client     kubernetes.Interface
	namespace  string
	name       string
	holderBase string
	duration   time.Duration
}

func NewKubernetesLeaseLocker(client kubernetes.Interface, namespace, name string) (*KubernetesLeaseLocker, error) {
	host, err := os.Hostname()
	if err != nil {
		return nil, fmt.Errorf("get hostname for OCI Lease holder: %w", err)
	}
	return &KubernetesLeaseLocker{
		client: client, namespace: namespace, name: name,
		holderBase: fmt.Sprintf("%s-%d", host, os.Getpid()), duration: defaultLeaseDuration,
	}, nil
}

func (l *KubernetesLeaseLocker) Lock(ctx context.Context) (context.Context, func(), error) {
	if l.client == nil || l.namespace == "" || l.name == "" {
		return nil, nil, fmt.Errorf("Kubernetes Lease client, namespace, and name are required")
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nil, fmt.Errorf("create OCI Lease operation identity")
	}
	holder := l.holderBase + "-" + hex.EncodeToString(nonce[:])
	for {
		acquired, err := l.tryAcquire(ctx, holder)
		if err != nil {
			return nil, nil, fmt.Errorf("acquire OCI mutation Lease: %w", err)
		}
		if acquired {
			break
		}
		select {
		case <-ctx.Done():
			return nil, nil, fmt.Errorf("waiting for OCI mutation Lease: %w", ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
	lockedCtx, cancel := context.WithCancel(ctx)
	stop := make(chan struct{})
	finished := make(chan struct{})
	go l.renew(lockedCtx, cancel, stop, finished, holder)
	var once sync.Once
	unlock := func() {
		once.Do(func() {
			close(stop)
			<-finished
			cancel()
			releaseCtx, releaseCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer releaseCancel()
			_ = l.release(releaseCtx, holder)
		})
	}
	return lockedCtx, unlock, nil
}

func (l *KubernetesLeaseLocker) tryAcquire(ctx context.Context, holder string) (bool, error) {
	leases := l.client.CoordinationV1().Leases(l.namespace)
	now := metav1.NewMicroTime(time.Now().UTC())
	lease, err := leases.Get(ctx, l.name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		duration := int32(l.duration.Seconds())
		_, err = leases.Create(ctx, &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: l.name, Namespace: l.namespace}, Spec: coordinationv1.LeaseSpec{
			HolderIdentity: &holder, LeaseDurationSeconds: &duration, AcquireTime: &now, RenewTime: &now,
		}}, metav1.CreateOptions{})
		if apierrors.IsAlreadyExists(err) || apierrors.IsConflict(err) {
			return false, nil
		}
		return err == nil, err
	}
	if err != nil {
		return false, err
	}
	if lease.Spec.HolderIdentity != nil && *lease.Spec.HolderIdentity == holder {
		return true, nil
	}
	if !leaseExpired(lease, time.Now()) {
		return false, nil
	}
	duration := int32(l.duration.Seconds())
	lease.Spec.HolderIdentity = &holder
	lease.Spec.LeaseDurationSeconds = &duration
	lease.Spec.AcquireTime = &now
	lease.Spec.RenewTime = &now
	if lease.Spec.LeaseTransitions == nil {
		transitions := int32(1)
		lease.Spec.LeaseTransitions = &transitions
	} else {
		*lease.Spec.LeaseTransitions++
	}
	_, err = leases.Update(ctx, lease, metav1.UpdateOptions{})
	if apierrors.IsConflict(err) {
		return false, nil
	}
	return err == nil, err
}

func (l *KubernetesLeaseLocker) renew(ctx context.Context, cancel context.CancelFunc, stop <-chan struct{}, finished chan<- struct{}, holder string) {
	defer close(finished)
	ticker := time.NewTicker(l.duration / 3)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return
		case <-ticker.C:
			if err := l.renewOnce(ctx, holder); err != nil {
				cancel()
				return
			}
		}
	}
}

func (l *KubernetesLeaseLocker) renewOnce(ctx context.Context, holder string) error {
	leases := l.client.CoordinationV1().Leases(l.namespace)
	lease, err := leases.Get(ctx, l.name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != holder {
		return fmt.Errorf("OCI mutation Lease ownership was lost")
	}
	now := metav1.NewMicroTime(time.Now().UTC())
	lease.Spec.RenewTime = &now
	duration := int32(l.duration.Seconds())
	lease.Spec.LeaseDurationSeconds = &duration
	_, err = leases.Update(ctx, lease, metav1.UpdateOptions{})
	return err
}

func (l *KubernetesLeaseLocker) release(ctx context.Context, holder string) error {
	leases := l.client.CoordinationV1().Leases(l.namespace)
	lease, err := leases.Get(ctx, l.name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != holder {
		return nil
	}
	lease.Spec.HolderIdentity = nil
	lease.Spec.AcquireTime = nil
	lease.Spec.RenewTime = nil
	_, err = leases.Update(ctx, lease, metav1.UpdateOptions{})
	return err
}

func leaseExpired(lease *coordinationv1.Lease, now time.Time) bool {
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity == "" {
		return true
	}
	duration := defaultLeaseDuration
	if lease.Spec.LeaseDurationSeconds != nil {
		duration = time.Duration(*lease.Spec.LeaseDurationSeconds) * time.Second
	}
	lastRenewed := lease.Spec.RenewTime
	if lastRenewed == nil {
		lastRenewed = lease.Spec.AcquireTime
	}
	return lastRenewed == nil || now.After(lastRenewed.Add(duration))
}
