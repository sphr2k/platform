package kube

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func boolPtr(v bool) *bool { return &v }

func TestClassifyPod(t *testing.T) {
	cases := []struct {
		name string
		pod  corev1.Pod
		want PodClass
	}{
		{
			name: "daemonset owned",
			pod: corev1.Pod{ObjectMeta: metav1.ObjectMeta{
				Name: "workload", Namespace: "default",
				OwnerReferences: []metav1.OwnerReference{{Kind: "DaemonSet", Controller: boolPtr(true)}},
			}},
			want: PodDaemonSet,
		},
		{
			name: "mirror",
			pod: corev1.Pod{ObjectMeta: metav1.ObjectMeta{
				Name: "static", Namespace: "kube-system",
				Annotations: map[string]string{mirrorPodAnnotation: "node-1"},
			}},
			want: PodMirror,
		},
		{
			name: "terminal succeeded",
			pod: corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: "done", Namespace: "default",
					OwnerReferences: []metav1.OwnerReference{{Kind: "Job", Controller: boolPtr(true)}},
				},
				Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
			},
			want: PodTerminal,
		},
		{
			name: "terminal failed",
			pod: corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "fail", Namespace: "default"},
				Status:     corev1.PodStatus{Phase: corev1.PodFailed},
			},
			want: PodTerminal,
		},
		{
			name: "unmanaged",
			pod:  corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "orphan", Namespace: "default"}},
			want: PodUnmanaged,
		},
		{
			name: "ordinary managed",
			pod: corev1.Pod{ObjectMeta: metav1.ObjectMeta{
				Name: "web", Namespace: "apps",
				OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Controller: boolPtr(true)}},
			}},
			want: PodDrainable,
		},
		{
			name: "terminating",
			pod: corev1.Pod{ObjectMeta: metav1.ObjectMeta{
				Name: "leaving", Namespace: "apps",
				DeletionTimestamp: &metav1.Time{},
				OwnerReferences:   []metav1.OwnerReference{{Kind: "ReplicaSet", Controller: boolPtr(true)}},
			}},
			want: PodTerminating,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyPod(tc.pod)
			if got.Class != tc.want {
				t.Fatalf("class = %s, want %s", got.Class, tc.want)
			}
			if got.Namespace != tc.pod.Namespace || got.Name != tc.pod.Name {
				t.Fatalf("identity = %s/%s", got.Namespace, got.Name)
			}
		})
	}
}

func TestClassifyPodEmptyDir(t *testing.T) {
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "cache", Namespace: "apps",
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Controller: boolPtr(true)}},
		},
		Spec: corev1.PodSpec{Volumes: []corev1.Volume{{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}}},
	}
	got := ClassifyPod(pod)
	if !got.EmptyDir || got.Class != PodDrainable {
		t.Fatalf("got %+v", got)
	}
}

func TestNodeInfoOfExtras(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "n2",
			CreationTimestamp: metav1.NewTime(time.Now().Add(-time.Hour)),
			Labels:            map[string]string{},
			Annotations:       map[string]string{"io.cilium.network.ipv4-cilium-host": "10.4.0.2"},
		},
		Spec: corev1.NodeSpec{Unschedulable: true},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
				{Type: corev1.NodeDiskPressure, Status: corev1.ConditionTrue},
			},
			Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "192.168.200.2"}},
			Capacity: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("4"),
				corev1.ResourceMemory: resource.MustParse("8Gi"),
			},
			NodeInfo: corev1.NodeSystemInfo{
				KubeletVersion:          "v1.34.3",
				OSImage:                 "Ubuntu 24.04.2 LTS",
				KernelVersion:           "6.8.0-71-generic",
				Architecture:            "amd64",
				ContainerRuntimeVersion: "containerd://2.1.3",
			},
		},
	}
	info := NodeInfoOf(node)
	if !info.Ready || !info.Unschedulable || info.CPU != "4" || info.Memory != "8Gi" {
		t.Fatalf("info = %+v", info)
	}
	if info.KubeletVersion != "v1.34.3" || info.CiliumHost != "10.4.0.2" {
		t.Fatalf("identity = %+v", info)
	}
	if len(info.Pressure) != 1 || info.Pressure[0] != string(corev1.NodeDiskPressure) {
		t.Fatalf("pressure = %v", info.Pressure)
	}
}

func TestLabelsMatch(t *testing.T) {
	ok, missing := LabelsMatch(map[string]string{"a": "1", "b": "2"}, map[string]string{"a": "1"})
	if !ok || len(missing) != 0 {
		t.Fatalf("ok=%v missing=%v", ok, missing)
	}
	ok, missing = LabelsMatch(map[string]string{"a": "1"}, map[string]string{"a": "2", "b": "3"})
	if ok || len(missing) != 2 {
		t.Fatalf("ok=%v missing=%v", ok, missing)
	}
}
