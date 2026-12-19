package status

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
	"github.com/sphr2k/platform/projects/homelabctl/internal/ssh"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

const SchemaVersion = "2"

const (
	StateOK          = "ok"
	StateDrift       = "drift"
	StateFailed      = "failed"
	StateUnavailable = "unavailable"
	StateSkipped     = "skipped"
)

// Layer is one independently collected status facet.
type Layer struct {
	State string `json:"state"`
	Data  any    `json:"data,omitempty"`
	Error string `json:"error,omitempty"`
}

// Report is the versioned public status document.
type Report struct {
	SchemaVersion string `json:"schemaVersion"`
	Name          string `json:"name"`
	Declaration   Layer  `json:"declaration"`
	Provider      Layer  `json:"provider"`
	SSH           Layer  `json:"ssh"`
	Host          Layer  `json:"host"`
	Kubernetes    Layer  `json:"kubernetes"`
	Labels        Layer  `json:"labels"`
	Workloads     Layer  `json:"workloads"`
	Cilium        Layer  `json:"cilium"`
}

type declarationData struct {
	Name              string            `json:"name"`
	Provider          config.Provider   `json:"provider"`
	Lifecycle         config.Lifecycle  `json:"lifecycle"`
	Labels            map[string]string `json:"labels"`
	ServerType        string            `json:"serverType,omitempty"`
	Location          string            `json:"location,omitempty"`
	Image             string            `json:"image,omitempty"`
	KubernetesVersion string            `json:"kubernetesVersion,omitempty"`
}

type providerData struct {
	Exists           bool   `json:"exists"`
	ProviderID       string `json:"providerID,omitempty"`
	Status           string `json:"status,omitempty"`
	IPv4             string `json:"ipv4,omitempty"`
	IPv6             string `json:"ipv6,omitempty"`
	Type             string `json:"type,omitempty"`
	Location         string `json:"location,omitempty"`
	Image            string `json:"image,omitempty"`
	Created          string `json:"created,omitempty"`
	Locked           bool   `json:"locked,omitempty"`
	Rescue           bool   `json:"rescue,omitempty"`
	TypeMatch        bool   `json:"typeMatch"`
	LocationMatch    bool   `json:"locationMatch"`
	ImageMatch       bool   `json:"imageMatch"`
	DeclaredType     string `json:"declaredType,omitempty"`
	DeclaredLocation string `json:"declaredLocation,omitempty"`
	DeclaredImage    string `json:"declaredImage,omitempty"`
}

type sshData struct {
	Reachable bool `json:"reachable"`
}

type hostData struct {
	UptimeSeconds   int    `json:"uptimeSeconds,omitempty"`
	Load            string `json:"load,omitempty"`
	Kernel          string `json:"kernel,omitempty"`
	RebootRequired  bool   `json:"rebootRequired"`
	DiskUsedPercent int    `json:"diskUsedPercent,omitempty"`
	DiskAvail       string `json:"diskAvail,omitempty"`
	CloudInit       string `json:"cloudInit,omitempty"`
}

type kubernetesData struct {
	Registered    bool              `json:"registered"`
	Ready         bool              `json:"ready"`
	InternalIP    string            `json:"internalIP,omitempty"`
	ProviderID    string            `json:"providerID,omitempty"`
	Taints        []corev1.Taint    `json:"taints,omitempty"`
	Labels        map[string]string `json:"labels,omitempty"`
	Age           string            `json:"age,omitempty"`
	Kubelet       string            `json:"kubelet,omitempty"`
	KubeletWant   string            `json:"kubeletWant,omitempty"`
	KubeletMatch  bool              `json:"kubeletMatch"`
	OSImage       string            `json:"osImage,omitempty"`
	Kernel        string            `json:"kernel,omitempty"`
	Arch          string            `json:"arch,omitempty"`
	Runtime       string            `json:"runtime,omitempty"`
	CPU           string            `json:"cpu,omitempty"`
	Memory        string            `json:"memory,omitempty"`
	Unschedulable bool              `json:"unschedulable,omitempty"`
	Pressure      []string          `json:"pressure,omitempty"`
	CiliumHost    string            `json:"ciliumHost,omitempty"`
	CiliumPodCIDR string            `json:"ciliumPodCIDR,omitempty"`
}

type workloadsData struct {
	Total       int    `json:"total"`
	Running     int    `json:"running"`
	Pending     int    `json:"pending"`
	Failed      int    `json:"failed"`
	NotReady    int    `json:"notReady"`
	Drainable   int    `json:"drainable"`
	DaemonSet   int    `json:"daemonSet"`
	Mirror      int    `json:"mirror"`
	Unmanaged   int    `json:"unmanaged"`
	Terminating int    `json:"terminating"`
	ReplaceSafe bool   `json:"replaceSafe"`
	Hint        string `json:"hint,omitempty"`
}

type meshData struct {
	Ready    bool   `json:"ready"`
	Pod      string `json:"pod,omitempty"`
	Restarts int32  `json:"restarts,omitempty"`
	Age      string `json:"age,omitempty"`
	Overlay  string `json:"overlay,omitempty"`
}

type labelFact struct {
	Key      string `json:"key"`
	Actual   string `json:"actual,omitempty"`
	Declared string `json:"declared"`
	Match    bool   `json:"match"`
}

type labelsData struct {
	Match   bool        `json:"match"`
	Missing []string    `json:"missing,omitempty"`
	Items   []labelFact `json:"items,omitempty"`
}

// ProviderReader is a read-only provider inspect.
type ProviderReader interface {
	Inspect(context.Context, config.Node) (backend.State, error)
}

// ClusterReader is a read-only Kubernetes inspect.
type ClusterReader interface {
	GetNode(ctx context.Context, name string) (*corev1.Node, error)
	ListNodePods(ctx context.Context, nodeName string) ([]corev1.Pod, error)
	CiliumReady(ctx context.Context, nodeName string) (bool, error)
}

// SSHReader is a non-waiting SSH/cloud-init/host inspect.
type SSHReader interface {
	Reachable(ctx context.Context, host, user string, timeout time.Duration) error
	CloudInitState(ctx context.Context, host, user string, timeout time.Duration) (string, error)
	HostFacts(ctx context.Context, host, user string, timeout time.Duration) (ssh.HostFacts, error)
}

// Checker collects layered read-only status.
type Checker struct {
	Provider        ProviderReader
	Kube            ClusterReader
	SSH             SSHReader
	ExpectedKubelet string
	Log             func(string, ...any)
	Timeout         time.Duration
}

// Check collects every layer independently.
func (c *Checker) Check(ctx context.Context, node config.Node) *Report {
	report := &Report{
		SchemaVersion: SchemaVersion,
		Name:          node.Name,
		Declaration:   Layer{State: StateOK, Data: declarationFrom(node, c.ExpectedKubelet)},
	}
	state, providerOK := c.collectProvider(ctx, node, report)
	c.collectSSH(ctx, node, state, providerOK, report)
	c.collectHost(ctx, node, state, report)
	info, kubeOK := c.collectKubernetes(ctx, node, report)
	c.collectLabels(node, info, kubeOK, report)
	pods := c.collectWorkloads(ctx, node, kubeOK, report)
	c.collectCilium(ctx, node, info, kubeOK, pods, report)
	return report
}

func declarationFrom(node config.Node, kubeVersion string) declarationData {
	return declarationData{
		Name: node.Name, Provider: node.Provider, Lifecycle: node.Lifecycle,
		Labels:     node.Labels,
		ServerType: node.Placement.ServerType, Location: node.Placement.Location,
		Image: node.Image.Name, KubernetesVersion: kubeVersion,
	}
}

func (c *Checker) collectProvider(ctx context.Context, node config.Node, report *Report) (backend.State, bool) {
	if c.Provider == nil {
		report.Provider = Layer{State: StateUnavailable, Error: "provider client is not configured"}
		return backend.State{}, false
	}
	state, err := c.Provider.Inspect(ctx, node)
	if err != nil {
		report.Provider = Layer{State: StateUnavailable, Error: err.Error()}
		return backend.State{}, false
	}
	data := providerData{
		Exists: state.Exists, ProviderID: state.ID, Status: state.Status,
		IPv4: state.IPv4, IPv6: state.IPv6, Type: state.Type, Location: state.Location,
		Image: state.Image, Created: state.Created, Locked: state.Locked, Rescue: state.Rescue,
		DeclaredType: node.Placement.ServerType, DeclaredLocation: node.Placement.Location,
		DeclaredImage: node.Image.Name,
		TypeMatch:     valueMatches(state.Type, node.Placement.ServerType),
		LocationMatch: valueMatches(state.Location, node.Placement.Location),
		ImageMatch:    valueMatches(state.Image, node.Image.Name),
	}
	if !state.Exists {
		report.Provider = Layer{State: StateFailed, Data: data, Error: "provider resource is absent"}
		return state, true
	}
	if !providerHealthy(state) {
		report.Provider = Layer{State: StateFailed, Data: data, Error: providerUnhealthyReason(state)}
		return state, true
	}
	if len(providerMismatches(data)) > 0 {
		report.Provider = Layer{State: StateDrift, Data: data}
		return state, true
	}
	report.Provider = Layer{State: StateOK, Data: data}
	return state, true
}

func providerHealthy(state backend.State) bool {
	if state.Locked || state.Rescue {
		return false
	}
	switch strings.ToLower(state.Status) {
	case "", "running", "poweredon":
		return true
	default:
		return false
	}
}

func providerUnhealthyReason(state backend.State) string {
	switch {
	case state.Locked:
		return "server is locked"
	case state.Rescue:
		return "rescue mode is enabled"
	default:
		return "server status is " + state.Status
	}
}

func providerMismatches(data providerData) []string {
	var mismatches []string
	if !data.TypeMatch && data.Type != "" && data.DeclaredType != "" {
		mismatches = append(mismatches, "type")
	}
	if !data.LocationMatch && data.Location != "" && data.DeclaredLocation != "" {
		mismatches = append(mismatches, "location")
	}
	if !data.ImageMatch && data.Image != "" && data.DeclaredImage != "" {
		mismatches = append(mismatches, "image")
	}
	return mismatches
}

func valueMatches(actual, declared string) bool {
	if actual == "" || declared == "" {
		return true
	}
	return strings.EqualFold(actual, declared)
}

func (c *Checker) collectSSH(ctx context.Context, node config.Node, state backend.State, providerOK bool, report *Report) {
	if !providerOK {
		report.SSH = Layer{State: StateSkipped, Error: "provider inspect unavailable"}
		return
	}
	if !state.Exists || state.IPv4 == "" {
		report.SSH = Layer{State: StateSkipped, Error: "provider address is absent"}
		return
	}
	if c.SSH == nil {
		report.SSH = Layer{State: StateUnavailable, Error: "ssh client is not configured"}
		return
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if err := c.SSH.Reachable(ctx, state.IPv4, node.Auth.Username, timeout); err != nil {
		report.SSH = Layer{State: StateFailed, Data: sshData{Reachable: false}, Error: err.Error()}
		return
	}
	report.SSH = Layer{State: StateOK, Data: sshData{Reachable: true}}
}

func (c *Checker) collectHost(ctx context.Context, node config.Node, state backend.State, report *Report) {
	if report.SSH.State != StateOK {
		report.Host = Layer{State: StateSkipped, Error: "ssh is not reachable"}
		return
	}
	if c.SSH == nil {
		report.Host = Layer{State: StateUnavailable, Error: "ssh client is not configured"}
		return
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	facts, err := c.SSH.HostFacts(ctx, state.IPv4, node.Auth.Username, timeout)
	if err != nil {
		report.Host = Layer{State: StateFailed, Error: err.Error()}
		return
	}
	cloud, err := c.SSH.CloudInitState(ctx, state.IPv4, node.Auth.Username, timeout)
	if err != nil && cloud == "" {
		cloud = "unknown"
	}
	data := hostData{
		UptimeSeconds: facts.UptimeSeconds, Load: facts.Load, Kernel: facts.Kernel,
		RebootRequired: facts.RebootRequired, DiskUsedPercent: facts.DiskUsedPercent,
		DiskAvail: facts.DiskAvail, CloudInit: strings.TrimPrefix(cloud, "status: "),
	}
	if facts.DiskUsedPercent >= 90 {
		report.Host = Layer{State: StateFailed, Data: data, Error: fmt.Sprintf("root disk is %d%% full", facts.DiskUsedPercent)}
		return
	}
	report.Host = Layer{State: StateOK, Data: data}
}

func (c *Checker) collectKubernetes(ctx context.Context, node config.Node, report *Report) (kube.NodeInfo, bool) {
	if c.Kube == nil {
		report.Kubernetes = Layer{State: StateUnavailable, Error: "kubernetes client is not configured"}
		return kube.NodeInfo{}, false
	}
	current, err := c.Kube.GetNode(ctx, node.Name)
	if apierrors.IsNotFound(err) {
		report.Kubernetes = Layer{State: StateFailed, Data: kubernetesData{Registered: false}, Error: "node is not registered"}
		return kube.NodeInfo{}, false
	}
	if err != nil {
		report.Kubernetes = Layer{State: StateUnavailable, Error: err.Error()}
		return kube.NodeInfo{}, false
	}
	info := kube.NodeInfoOf(current)
	want := strings.TrimPrefix(c.ExpectedKubelet, "v")
	got := strings.TrimPrefix(info.KubeletVersion, "v")
	data := kubernetesData{
		Registered: true, Ready: info.Ready, InternalIP: info.InternalIP,
		ProviderID: info.ProviderID, Taints: info.Taints, Labels: info.Labels,
		Age: humanAge(info.CreatedAt), Kubelet: info.KubeletVersion, KubeletWant: c.ExpectedKubelet,
		KubeletMatch: want == "" || got == "" || want == got,
		OSImage:      info.OSImage, Kernel: info.KernelVersion, Arch: info.Architecture,
		Runtime: info.ContainerRuntime, CPU: info.CPU, Memory: info.Memory,
		Unschedulable: info.Unschedulable, Pressure: info.Pressure,
		CiliumHost: info.CiliumHost, CiliumPodCIDR: info.CiliumPodCIDR,
	}
	if !info.Ready {
		report.Kubernetes = Layer{State: StateFailed, Data: data, Error: "node is not Ready"}
		return info, true
	}
	if len(info.Pressure) > 0 {
		report.Kubernetes = Layer{State: StateFailed, Data: data, Error: "node pressure: " + strings.Join(info.Pressure, ", ")}
		return info, true
	}
	report.Kubernetes = Layer{State: StateOK, Data: data}
	return info, true
}

func (c *Checker) collectLabels(node config.Node, info kube.NodeInfo, kubeOK bool, report *Report) {
	if report.Kubernetes.State == StateUnavailable {
		report.Labels = Layer{State: StateUnavailable, Error: "kubernetes inspect unavailable"}
		return
	}
	if info.Labels == nil && !kubeOK {
		report.Labels = Layer{State: StateUnavailable, Error: "node is not registered"}
		return
	}
	items := make([]labelFact, 0, len(node.Labels))
	var missing []string
	for _, key := range sortedKeys(node.Labels) {
		want := node.Labels[key]
		got, present := info.Labels[key]
		match := present && got == want
		items = append(items, labelFact{Key: key, Actual: got, Declared: want, Match: match})
		if !match {
			missing = append(missing, key)
		}
	}
	data := labelsData{Match: len(missing) == 0, Missing: missing, Items: items}
	if len(missing) > 0 {
		report.Labels = Layer{State: StateDrift, Data: data}
		return
	}
	report.Labels = Layer{State: StateOK, Data: data}
}

func sortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func (c *Checker) collectWorkloads(ctx context.Context, node config.Node, kubeOK bool, report *Report) []corev1.Pod {
	if report.Kubernetes.State == StateUnavailable {
		report.Workloads = Layer{State: StateUnavailable, Error: "kubernetes inspect unavailable"}
		return nil
	}
	if !kubeOK {
		report.Workloads = Layer{State: StateUnavailable, Error: "node is not registered"}
		return nil
	}
	if c.Kube == nil {
		report.Workloads = Layer{State: StateUnavailable, Error: "kubernetes client is not configured"}
		return nil
	}
	pods, err := c.Kube.ListNodePods(ctx, node.Name)
	if err != nil {
		report.Workloads = Layer{State: StateUnavailable, Error: err.Error()}
		return nil
	}
	data := summarizeWorkloads(pods)
	if !data.ReplaceSafe {
		report.Workloads = Layer{State: StateFailed, Data: data, Error: data.Hint}
		return pods
	}
	report.Workloads = Layer{State: StateOK, Data: data}
	return pods
}

func summarizeWorkloads(pods []corev1.Pod) workloadsData {
	data := workloadsData{Total: len(pods), ReplaceSafe: true}
	var dsNotReady int
	for _, pod := range pods {
		switch pod.Status.Phase {
		case corev1.PodRunning:
			data.Running++
		case corev1.PodPending:
			data.Pending++
		case corev1.PodFailed:
			data.Failed++
		}
		if pod.Status.Phase == corev1.PodRunning && !podReady(pod) {
			data.NotReady++
		}
		classified := kube.ClassifyPod(pod)
		switch classified.Class {
		case kube.PodDrainable:
			data.Drainable++
		case kube.PodDaemonSet:
			data.DaemonSet++
			if !podReady(pod) && pod.Status.Phase != corev1.PodSucceeded {
				dsNotReady++
			}
		case kube.PodMirror:
			data.Mirror++
		case kube.PodUnmanaged:
			data.Unmanaged++
		case kube.PodTerminating:
			data.Terminating++
		}
	}
	switch {
	case data.Unmanaged > 0:
		data.ReplaceSafe = false
		data.Hint = fmt.Sprintf("replace blocked by %d unmanaged pod(s)", data.Unmanaged)
	case data.Failed > 0:
		data.ReplaceSafe = false
		data.Hint = fmt.Sprintf("%d failed pod(s)", data.Failed)
	case data.Pending > 0:
		data.Hint = fmt.Sprintf("%d pending", data.Pending)
	case data.Drainable == 0:
		data.Hint = "no drainable pods"
	default:
		data.Hint = fmt.Sprintf("%d drainable", data.Drainable)
	}
	if dsNotReady > 0 && data.ReplaceSafe {
		data.Hint += fmt.Sprintf("  %d daemonset not ready", dsNotReady)
	}
	return data
}

func podReady(pod corev1.Pod) bool {
	if pod.Status.Phase != corev1.PodRunning {
		return false
	}
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func (c *Checker) collectCilium(ctx context.Context, node config.Node, info kube.NodeInfo, kubeOK bool, pods []corev1.Pod, report *Report) {
	set := func(layer Layer) { report.Cilium = layer }
	name := "cilium"
	if report.Kubernetes.State == StateUnavailable {
		set(Layer{State: StateUnavailable, Error: "kubernetes inspect unavailable"})
		return
	}
	if !kubeOK {
		set(Layer{State: StateUnavailable, Error: "node is not registered"})
		return
	}
	var (
		ready bool
		err   error
	)
	ready, err = c.Kube.CiliumReady(ctx, node.Name)
	data := meshFromPods(pods)
	if info.CiliumHost != "" {
		data.Overlay = info.CiliumHost
	} else if info.CiliumPodCIDR != "" {
		data.Overlay = info.CiliumPodCIDR
	}
	if err != nil {
		set(Layer{State: StateFailed, Data: data, Error: err.Error()})
		return
	}
	if !ready {
		data.Ready = false
		set(Layer{State: StateFailed, Data: data, Error: name + " is not Ready"})
		return
	}
	data.Ready = true
	set(Layer{State: StateOK, Data: data})
}

func meshFromPods(pods []corev1.Pod) meshData {
	const namespace, wantKey, wantVal = "kube-system", "k8s-app", "cilium"
	for _, pod := range pods {
		if pod.Namespace != namespace || pod.Labels[wantKey] != wantVal {
			continue
		}
		var restarts int32
		for _, cs := range pod.Status.ContainerStatuses {
			restarts += cs.RestartCount
		}
		return meshData{Pod: pod.Name, Restarts: restarts, Age: humanAge(pod.CreationTimestamp.Time)}
	}
	return meshData{}
}

// HasRequiredFailures is true when a required layer is unhealthy.
// Declaration drift is visible but not a failure.
func (r *Report) HasRequiredFailures() bool {
	required := []Layer{r.Provider, r.Kubernetes, r.Labels, r.Cilium, r.Workloads}
	for _, layer := range required {
		if layer.State != StateOK && layer.State != StateDrift && layer.State != "" {
			return true
		}
	}
	if r.Host.State == StateFailed {
		return true
	}
	return false
}

func formatProvider(layer Layer) view {
	data, _ := layer.Data.(providerData)
	switch layer.State {
	case StateFailed:
		if !data.Exists {
			return noteView("missing")
		}
	case StateSkipped:
		return noteView("skipped")
	case StateUnavailable:
		return noteView(humanErr(layer))
	}
	if layer.State != StateOK && layer.State != StateFailed && layer.State != StateDrift {
		return noteView(humanErr(layer))
	}
	age := ""
	if data.Created != "" {
		if created, err := time.Parse(time.RFC3339, data.Created); err == nil {
			age = humanAge(created)
		}
	}
	out := view{cols: []tableCol{
		col("power", data.Status),
		col("ipv4", data.IPv4),
		col("ipv6", data.IPv6),
		factCol("type", data.Type, data.DeclaredType),
		factCol("location", data.Location, data.DeclaredLocation),
		factCol("image", data.Image, data.DeclaredImage),
		col("age", age),
	}}
	if data.Locked {
		out = out.withNote("locked")
	}
	if data.Rescue {
		out = out.withNote("rescue mode")
	}
	if layer.State == StateFailed && layer.Error != "" && data.Exists {
		out = out.withNote(humanErr(layer))
	}
	if len(out.allCols()) == 0 && len(out.notes) == 0 {
		return noteView(humanErr(layer))
	}
	return out
}

func formatServer(provider, ssh Layer) view {
	out := formatProvider(provider)
	if ssh.State == StateOK {
		cols := make([]tableCol, 0, len(out.cols)+1)
		if len(out.cols) > 0 {
			cols = append(cols, out.cols[0])
			cols = append(cols, tableCol{header: "ssh", value: "reachable"})
			cols = append(cols, out.cols[1:]...)
		} else {
			cols = append(cols, tableCol{header: "ssh", value: "reachable"})
		}
		out.cols = cols
		return out
	}
	if ssh.State == StateSkipped {
		return out.withNote("ssh skipped")
	}
	return out.withNote(humanErr(ssh))
}

func combinedState(states ...string) string {
	result := StateOK
	for _, state := range states {
		switch state {
		case StateFailed, StateUnavailable:
			return state
		case StateDrift:
			result = StateDrift
		case StateSkipped:
			if result == StateOK {
				result = StateSkipped
			}
		}
	}
	return result
}

const driftArrow = " → "

func factCol(header, actual, declared string) tableCol {
	if actual == "" && declared == "" {
		return tableCol{header: header}
	}
	if declared != "" && actual != "" && !strings.EqualFold(actual, declared) {
		return tableCol{header: header, value: actual + driftArrow + declared, from: actual, to: declared}
	}
	if actual == "" {
		return col(header, declared)
	}
	return col(header, actual)
}

func labelCol(header, actual, declared string, match bool) tableCol {
	if !match && actual == "" {
		return tableCol{header: header, value: "—" + driftArrow + declared, from: "—", to: declared}
	}
	return factCol(header, actual, declared)
}

func formatSSH(layer Layer) view {
	switch layer.State {
	case StateOK:
		return view{cols: []tableCol{col("login", "reachable")}}
	case StateSkipped:
		return noteView("skipped")
	default:
		return noteView(humanErr(layer))
	}
}

func formatHost(layer Layer) view {
	data, _ := layer.Data.(hostData)
	switch layer.State {
	case StateSkipped:
		return noteView("skipped")
	case StateUnavailable:
		return noteView(humanErr(layer))
	case StateFailed:
		if data == (hostData{}) {
			return noteView(humanErr(layer))
		}
	}
	if layer.State != StateOK && layer.State != StateFailed {
		return noteView(humanErr(layer))
	}
	disk := ""
	if data.DiskUsedPercent > 0 {
		disk = fmt.Sprintf("%d%%", data.DiskUsedPercent)
		if data.DiskAvail != "" {
			disk += " · " + data.DiskAvail
		}
	}
	reboot := ""
	if data.UptimeSeconds > 0 || data.Load != "" || data.Kernel != "" || disk != "" {
		if data.RebootRequired {
			reboot = "yes"
		} else {
			reboot = "no"
		}
	}
	uptime := ""
	if data.UptimeSeconds > 0 {
		uptime = humanDuration(time.Duration(data.UptimeSeconds) * time.Second)
	}
	out := view{cols: []tableCol{
		col("uptime", uptime),
		col("disk", disk),
		col("load", data.Load),
		col("reboot", reboot),
		col("kernel", data.Kernel),
		col("cloud-init", data.CloudInit),
	}}
	if layer.State == StateFailed && layer.Error != "" {
		out = out.withNote(humanErr(layer))
	}
	if len(out.allCols()) == 0 && len(out.notes) == 0 {
		return noteView("ok")
	}
	return out
}

func formatKubernetes(node Layer) view {
	data, _ := node.Data.(kubernetesData)
	switch node.State {
	case StateUnavailable:
		return noteView(humanErr(node))
	case StateFailed:
		if !data.Registered {
			return noteView("not registered")
		}
	}
	state := "Ready"
	if !data.Ready {
		state = "NotReady"
	}
	ip := col("ip", data.InternalIP)
	kubelet := col("kubelet", data.Kubelet)
	if !data.KubeletMatch && data.KubeletWant != "" {
		kubelet = factCol("kubelet", data.Kubelet, data.KubeletWant)
	}
	sched := ""
	if data.Unschedulable {
		sched = "cordoned"
	}
	out := view{cols: []tableCol{
		col("state", state),
		ip,
		col("age", data.Age),
		kubelet,
		col("os", data.OSImage),
		col("arch", data.Arch),
		col("cpu", data.CPU),
		col("memory", data.Memory),
		col("kernel", data.Kernel),
		col("runtime", formatRuntime(data.Runtime)),
		col("sched", sched),
	}}
	if len(data.Pressure) > 0 {
		out = out.withNote("pressure " + strings.Join(data.Pressure, ", "))
	}
	if taints := formatTaints(data.Taints); taints != "" {
		out = out.withNote(taints)
	}
	return out
}

func formatRuntime(runtime string) string {
	const containerdPrefix = "containerd://"
	if strings.HasPrefix(runtime, containerdPrefix) {
		return "containerd " + strings.TrimPrefix(runtime, containerdPrefix)
	}
	return runtime
}

func formatTaints(taints []corev1.Taint) string {
	var parts []string
	for _, taint := range taints {
		switch taint.Key {
		case "node.kubernetes.io/unschedulable", "node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable":
			continue
		}
		item := taint.Key
		if taint.Value != "" {
			item += "=" + taint.Value
		}
		item += ":" + string(taint.Effect)
		parts = append(parts, item)
		if len(parts) == 3 {
			break
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "taints " + strings.Join(parts, ", ")
}

func formatWorkloads(layer Layer) view {
	data, _ := layer.Data.(workloadsData)
	switch layer.State {
	case StateSkipped:
		return noteView("skipped")
	case StateUnavailable:
		return noteView(humanErr(layer))
	}
	replace := "ok"
	if !data.ReplaceSafe {
		replace = "blocked"
	}
	out := view{cols: []tableCol{
		col("pods", fmt.Sprintf("%d", data.Total)),
		col("drainable", fmt.Sprintf("%d", data.Drainable)),
		col("daemonsets", fmt.Sprintf("%d", data.DaemonSet)),
	}}
	if data.Mirror > 0 {
		out.cols = append(out.cols, col("static", fmt.Sprintf("%d", data.Mirror)))
	}
	if data.Unmanaged > 0 {
		out.cols = append(out.cols, col("unmanaged", fmt.Sprintf("%d", data.Unmanaged)))
	}
	if data.Pending > 0 {
		out.cols = append(out.cols, col("pending", fmt.Sprintf("%d", data.Pending)))
	}
	if data.Failed > 0 {
		out.cols = append(out.cols, col("failed", fmt.Sprintf("%d", data.Failed)))
	}
	if data.NotReady > 0 {
		out.cols = append(out.cols, col("not-ready", fmt.Sprintf("%d", data.NotReady)))
	}
	if data.Terminating > 0 {
		out.cols = append(out.cols, col("terminating", fmt.Sprintf("%d", data.Terminating)))
	}
	out.cols = append(out.cols, col("replace", replace))
	if !data.ReplaceSafe && data.Hint != "" {
		out = out.withNote(data.Hint)
	}
	return out
}

func formatLabels(layer Layer) view {
	data, _ := layer.Data.(labelsData)
	switch layer.State {
	case StateUnavailable, StateSkipped:
		return noteView(humanErr(layer))
	}
	if len(data.Items) == 0 {
		if layer.State == StateFailed {
			return noteView(humanErr(layer))
		}
		return view{cols: []tableCol{col("labels", "none")}}
	}
	cols := make([]tableCol, 0, len(data.Items))
	for _, item := range data.Items {
		cols = append(cols, labelCol(shortLabelKey(item.Key), item.Actual, item.Declared, item.Match))
	}
	return view{cols: cols}
}

func shortLabelKey(key string) string {
	if i := strings.LastIndex(key, "/"); i >= 0 && i+1 < len(key) {
		return key[i+1:]
	}
	return key
}

func formatReady(layer Layer) view {
	data, _ := layer.Data.(meshData)
	switch layer.State {
	case StateOK, StateFailed:
		state := "ready"
		if layer.State != StateOK {
			state = "not ready"
		}
		restarts := ""
		if data.Restarts > 0 {
			restarts = fmt.Sprintf("%d", data.Restarts)
		}
		out := view{cols: []tableCol{
			col("state", state),
			col("pod", data.Pod),
			col("age", data.Age),
			col("restarts", restarts),
			col("overlay", data.Overlay),
		}}
		if layer.State == StateFailed && layer.Error != "" {
			out = out.withNote(humanErr(layer))
		}
		return out
	default:
		return noteView(humanErr(layer))
	}
}

func humanErr(layer Layer) string {
	if layer.Error == "" {
		return layer.State
	}
	msg := layer.Error
	switch {
	case strings.Contains(msg, "no supported methods remain"), strings.Contains(msg, "no SSH identity"):
		return "failed  no usable SSH identity (agent or key)"
	case strings.Contains(msg, "provider inspect unavailable"):
		return "skipped"
	case strings.Contains(msg, "provider address is absent"):
		return "skipped"
	default:
		return layer.State + "  " + msg
	}
}

func orDash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

func nonEmpty(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			out = append(out, value)
		}
	}
	return out
}

func humanAge(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return humanDuration(time.Since(t))
}

func humanDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		hours := int(d.Hours())
		mins := int(d.Minutes()) % 60
		if mins == 0 {
			return fmt.Sprintf("%dh", hours)
		}
		return fmt.Sprintf("%dh%dm", hours, mins)
	default:
		days := int(d.Hours()) / 24
		hours := int(d.Hours()) % 24
		if hours == 0 {
			return fmt.Sprintf("%dd", days)
		}
		return fmt.Sprintf("%dd%dh", days, hours)
	}
}

// PrintJSON writes only the JSON document to stdout.
func (r *Report) PrintJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
