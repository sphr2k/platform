package kube

import (
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// DrainResult reports remaining blockers after a drain attempt.
type DrainResult struct {
	Blockers []ClassifiedPod
}

func (r DrainResult) Error() string {
	if len(r.Blockers) == 0 {
		return ""
	}
	parts := make([]string, 0, len(r.Blockers))
	for _, pod := range r.Blockers {
		parts = append(parts, pod.Namespace+"/"+pod.Name)
	}
	return "drain blocked by " + strings.Join(parts, ", ")
}

// DrainClient is the typed subset drain needs.
type DrainClient interface {
	Cordon(ctx context.Context, name string) error
	Uncordon(ctx context.Context, name string) error
	ListNodePods(ctx context.Context, nodeName string) ([]corev1.Pod, error)
	Evict(ctx context.Context, namespace, name string) error
}

// Drainer performs a PDB-aware drain using typed Node and Eviction APIs.
type Drainer struct {
	Client  DrainClient
	Backoff time.Duration
	Log     func(string, ...any)
}

// Drain cordons the node, evicts drainable pods, and reports unmanaged blockers.
// On timeout or blocker failure the node is uncordoned and provider deletion
// must not run.
func (d *Drainer) Drain(ctx context.Context, nodeName string) error {
	if err := d.Client.Cordon(ctx, nodeName); err != nil {
		if apierrors.IsNotFound(err) {
			if d.Log != nil {
				d.Log("kubernetes node %s is absent; skip drain", nodeName)
			}
			return nil
		}
		return fmt.Errorf("cordon %s: %w", nodeName, err)
	}
	if err := d.evictLoop(ctx, nodeName); err != nil {
		if uncordonErr := d.Client.Uncordon(ctx, nodeName); uncordonErr != nil && d.Log != nil {
			d.Log("uncordon %s after drain failure: %v", nodeName, uncordonErr)
		}
		return err
	}
	return nil
}

func (d *Drainer) evictLoop(ctx context.Context, nodeName string) error {
	backoff := d.Backoff
	if backoff <= 0 {
		backoff = 2 * time.Second
	}
	for {
		pods, err := d.Client.ListNodePods(ctx, nodeName)
		if err != nil {
			return fmt.Errorf("list pods on %s: %w", nodeName, err)
		}
		var drainable []ClassifiedPod
		var blockers []ClassifiedPod
		remaining := 0
		for _, pod := range pods {
			classified := ClassifyPod(pod)
			switch classified.Class {
			case PodDaemonSet, PodMirror, PodTerminal:
				continue
			case PodUnmanaged:
				blockers = append(blockers, classified)
			case PodTerminating, PodDrainable:
				remaining++
				if classified.Class == PodDrainable {
					drainable = append(drainable, classified)
				}
			}
		}
		if len(blockers) > 0 {
			return DrainResult{Blockers: blockers}
		}
		if remaining == 0 {
			return nil
		}
		for _, pod := range drainable {
			if err := d.Client.Evict(ctx, pod.Namespace, pod.Name); err != nil {
				if IsTooManyRequests(err) {
					if d.Log != nil {
						d.Log("PDB rejected eviction of %s/%s; retrying", pod.Namespace, pod.Name)
					}
					continue
				}
				if IsNotFound(err) {
					continue
				}
				return fmt.Errorf("evict %s/%s: %w", pod.Namespace, pod.Name, err)
			}
		}
		select {
		case <-ctx.Done():
			pods, listErr := d.Client.ListNodePods(ctx, nodeName)
			if listErr == nil {
				var leftover []ClassifiedPod
				for _, pod := range pods {
					classified := ClassifyPod(pod)
					if classified.Class == PodDrainable || classified.Class == PodUnmanaged || classified.Class == PodTerminating {
						leftover = append(leftover, classified)
					}
				}
				if len(leftover) > 0 {
					return fmt.Errorf("%w: %s", ctx.Err(), DrainResult{Blockers: leftover}.Error())
				}
			}
			return ctx.Err()
		case <-time.After(backoff):
		}
	}
}
