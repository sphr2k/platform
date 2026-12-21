package hostupdate

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/kubectl/pkg/drain"
)

func (t Topology) client() (kubernetes.Interface, error) {
	path := "/etc/rancher/k3s/k3s.yaml"
	if t.Role == "agent" {
		path = "/var/lib/rancher/k3s/agent/kubelet.kubeconfig"
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", path)
	if err != nil {
		return nil, err
	}
	cfg.Timeout = 30 * time.Second
	return kubernetes.NewForConfig(cfg)
}

func (t Topology) node(ctx context.Context, id string) (nodeInfo, error) {
	var n nodeInfo
	c, err := t.client()
	if err != nil {
		return n, err
	}
	b, err := c.CoreV1().RESTClient().Get().SetHeader("Accept", "application/json").Resource("nodes").Name(id).DoRaw(ctx)
	if err != nil || json.Unmarshal(b, &n) != nil || n.Metadata.ResourceVersion == "" {
		return n, blocked
	}
	return n, nil
}

func (t Topology) patchNode(ctx context.Context, id string, patch any) error {
	c, err := t.client()
	if err != nil {
		return err
	}
	_, err = c.CoreV1().Nodes().Patch(ctx, id, types.MergePatchType, []byte(encoded(patch)), metav1.PatchOptions{})
	return err
}

func checkServerAPI(ctx context.Context, boot string) error {
	t := Topology{Role: "server"}
	c, err := t.client()
	if err != nil {
		return err
	}
	b, err := c.Discovery().RESTClient().Get().AbsPath("/readyz").Timeout(10 * time.Second).DoRaw(ctx)
	if err != nil || strings.TrimSpace(string(b)) != "ok" {
		return blocked
	}
	n, err := t.node(ctx, readValue("/etc/platform-host"))
	if err != nil || !n.ready() || n.Status.NodeInfo.BootID != boot {
		return blocked
	}
	return nil
}

func (t Topology) network(ctx context.Context) error {
	c, err := t.client()
	if err != nil {
		return err
	}
	return wait.PollUntilContextTimeout(ctx, time.Second, 15*time.Second, true, func(ctx context.Context) (bool, error) {
		ds, err := c.AppsV1().DaemonSets("kube-system").Get(ctx, "cilium", metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		s := ds.Status
		return s.ObservedGeneration >= ds.Generation && s.DesiredNumberScheduled > 0 && s.UpdatedNumberScheduled == s.DesiredNumberScheduled && s.NumberAvailable == s.DesiredNumberScheduled, nil
	})
}

func (t Topology) drainer(ctx context.Context, c kubernetes.Interface) *drain.Helper {
	return &drain.Helper{Ctx: ctx, Client: c, Out: os.Stdout, ErrOut: os.Stderr, GracePeriodSeconds: -1, Timeout: 4 * time.Minute, IgnoreAllDaemonSets: true, DeleteEmptyDirData: true, DisableEviction: len(t.Workers) == 1}
}

func (t Topology) drainWorker(ctx context.Context, id string) error {
	c, err := t.client()
	if err != nil {
		return err
	}
	limited, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	return drain.RunNodeDrain(t.drainer(limited, c), id)
}
