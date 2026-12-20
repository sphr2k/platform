package homelab

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
)

type agentReport struct {
	Msg, Node, Mode, Digest, Failure string
	Connected                        bool
	Generation                       int64
}

// The DaemonSet has no Kubernetes write permissions. Read only recent,
// boot-confirmed observations from the current operator container.
func reportAgentStatus(ctx context.Context, client coreclient.CoreV1Interface, out io.Writer) error {
	pods := client.Pods("platform-operator")
	list, err := pods.List(ctx, metav1.ListOptions{LabelSelector: "app=platform-operator"})
	if err != nil {
		return err
	}
	since, limit := int64(150), int64(65536)
	for _, pod := range list.Items {
		if pod.DeletionTimestamp != nil {
			continue
		}
		node := pod.Spec.NodeName
		data, err := pods.GetLogs(pod.Name, &core.PodLogOptions{Container: "operator", SinceSeconds: &since, LimitBytes: &limit}).DoRaw(ctx)
		if err != nil {
			fmt.Fprintf(out, "%s operator logs unavailable: %v\n", node, err)
			continue
		}
		report, ok := latestAgent(data, node)
		if !ok {
			fmt.Fprintf(out, "%s no recent agent observation\n", node)
			continue
		}
		fmt.Fprintf(out, "%s cached mode %s generation %d digest %s NRI connected %t\n", node, report.Mode, report.Generation, report.Digest, report.Connected)
		if report.Failure != "" {
			fmt.Fprintf(out, "%s last hook failure %s\n", node, report.Failure)
		}
	}
	return nil
}

func latestAgent(data []byte, node string) (agentReport, bool) {
	var last agentReport
	for _, line := range bytes.Split(data, []byte("\n")) {
		var r agentReport
		if json.Unmarshal(line, &r) == nil && r.Msg == "imageguard observation" && r.Node == node && node != "" {
			last = r
		}
	}
	return last, last.Node != ""
}
