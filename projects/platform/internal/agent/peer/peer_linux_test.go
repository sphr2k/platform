package peer

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

const pod = "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod9044.slice/"

func TestAuthorize(t *testing.T) {
	var r Registry
	r.Replace(map[string]Container{"stale": Operator})
	r.Replace(map[string]Container{"other": {Namespace: "default", Name: "operator"}, "sidecar": {Namespace: "platform-operator", Name: "proxy"}})
	r.Add("op", Operator)
	r.Add("gone", Operator)
	r.Remove("gone")
	for name, test := range map[string]struct {
		cgroup string
		ok     bool
	}{
		"operator":         {pod + "cri-containerd-op.scope\n", true},
		"operator child":   {pod + "cri-containerd-op.scope/init\n", true},
		"other namespace":  {pod + "cri-containerd-other.scope\n", false},
		"other container":  {pod + "cri-containerd-sidecar.scope\n", false},
		"removed":          {pod + "cri-containerd-gone.scope\n", false},
		"before replace":   {pod + "cri-containerd-stale.scope\n", false},
		"nested imitation": {pod + "cri-containerd-other.scope/cri-containerd-op.scope\n", false},
		"host service":     {"0::/system.slice/cri-containerd-op.scope\n", false},
		"pod slice only":   {pod + "\n", false},
		"empty":            {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			if err := r.authorize(test.cgroup); (err == nil) != test.ok {
				t.Fatalf("authorize: %v", err)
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
