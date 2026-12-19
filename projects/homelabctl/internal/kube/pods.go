package kube

import (
	corev1 "k8s.io/api/core/v1"
)

const (
	mirrorPodAnnotation = "kubernetes.io/config.mirror"
	daemonSetKind       = "DaemonSet"
)

// PodClass is the drain classification of a pod.
type PodClass string

const (
	PodDaemonSet   PodClass = "daemonset"
	PodMirror      PodClass = "mirror"
	PodTerminal    PodClass = "terminal"
	PodTerminating PodClass = "terminating"
	PodUnmanaged   PodClass = "unmanaged"
	PodDrainable   PodClass = "drainable"
)

// ClassifiedPod is a node-local pod with owner metadata used by drain.
type ClassifiedPod struct {
	Namespace string
	Name      string
	Class     PodClass
	EmptyDir  bool
}

// ClassifyPod assigns a drain class.
func ClassifyPod(pod corev1.Pod) ClassifiedPod {
	classified := ClassifiedPod{
		Namespace: pod.Namespace,
		Name:      pod.Name,
		EmptyDir:  hasEmptyDir(pod),
	}
	if pod.Annotations[mirrorPodAnnotation] != "" {
		classified.Class = PodMirror
		return classified
	}
	if ownedByDaemonSet(pod) {
		classified.Class = PodDaemonSet
		return classified
	}
	if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
		classified.Class = PodTerminal
		return classified
	}
	if pod.DeletionTimestamp != nil {
		classified.Class = PodTerminating
		return classified
	}
	if !hasControllerOwner(pod) {
		classified.Class = PodUnmanaged
		return classified
	}
	classified.Class = PodDrainable
	return classified
}

func isStaticPod(pod corev1.Pod) bool {
	return pod.Annotations[mirrorPodAnnotation] != ""
}

func ownedByDaemonSet(pod corev1.Pod) bool {
	for _, ref := range pod.OwnerReferences {
		if ref.Controller != nil && *ref.Controller && ref.Kind == daemonSetKind {
			return true
		}
	}
	return false
}

func hasControllerOwner(pod corev1.Pod) bool {
	for _, ref := range pod.OwnerReferences {
		if ref.Controller != nil && *ref.Controller && ref.Kind != "" {
			return true
		}
	}
	return false
}

func hasEmptyDir(pod corev1.Pod) bool {
	for _, vol := range pod.Spec.Volumes {
		if vol.EmptyDir != nil {
			return true
		}
	}
	return false
}
