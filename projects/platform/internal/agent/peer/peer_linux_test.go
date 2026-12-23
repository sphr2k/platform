package peer

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

const pod = "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod9044.slice/"

func TestIdentify(t *testing.T) {
	var r Registry
	r.Replace(map[string]Container{"stale": Operator})
	r.Replace(map[string]Container{"other": {Namespace: "default", Name: "operator"}, "sidecar": {Namespace: "platform-operator", Name: "proxy"}})
	r.Add("op", Operator)
	r.Add("in", Installer)
	r.Add("gone", Operator)
	r.Remove("gone")
	for name, test := range map[string]struct {
		cgroup string
		want   Caller
	}{
		"operator":         {pod + "cri-containerd-op.scope\n", Caller{"op", Operator}},
		"operator child":   {pod + "cri-containerd-op.scope/init\n", Caller{"op", Operator}},
		"installer":        {pod + "cri-containerd-in.scope\n", Caller{"in", Installer}},
		"other namespace":  {pod + "cri-containerd-other.scope\n", Caller{"other", Container{"default", "operator"}}},
		"other container":  {pod + "cri-containerd-sidecar.scope\n", Caller{"sidecar", Container{"platform-operator", "proxy"}}},
		"removed":          {pod + "cri-containerd-gone.scope\n", Caller{}},
		"before replace":   {pod + "cri-containerd-stale.scope\n", Caller{}},
		"nested imitation": {pod + "cri-containerd-other.scope/cri-containerd-op.scope\n", Caller{"other", Container{"default", "operator"}}},
		"host service":     {"0::/system.slice/cri-containerd-op.scope\n", Caller{}},
		"pod slice only":   {pod + "\n", Caller{}},
		"empty":            {"", Caller{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := r.identify(test.cgroup)
			if got != test.want || (err == nil) != (test.want != Caller{}) {
				t.Fatalf("identify: %+v, %v", got, err)
			}
		})
	}
}

func TestPeerCgroupNamesConnectingProcess(t *testing.T) {
	l, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client, err := net.Dial("unix", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	want, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	got, err := peerCgroup(server)
	if err != nil || got != string(want) {
		t.Fatalf("peer cgroup %q, want %q: %v", got, want, err)
	}
}
