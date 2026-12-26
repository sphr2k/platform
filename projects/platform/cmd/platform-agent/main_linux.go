// Command platform-agent runs on every managed host. It serves local Kairos
// observations, verifies containers in the OCI hook, writes node configuration
// and applies Kairos updates.
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/google/uuid"
	"github.com/sphr2k/platform/projects/platform/internal/agent/nodeconfig"
	"github.com/sphr2k/platform/projects/platform/internal/agent/nri"
	"github.com/sphr2k/platform/projects/platform/internal/agent/peer"
	"github.com/sphr2k/platform/projects/platform/internal/agent/rpc"
	"github.com/sphr2k/platform/projects/platform/internal/buildinfo"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

// Set by release builds.
var (
	version        = "dev"
	sourceRevision = "unknown"
)

func main() {
	if buildinfo.Print(os.Stdout, "platform-agent", version, sourceRevision, os.Args[1:]) {
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "imageguard-hook" {
		if err := k3s.Hook(os.Stdin); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 3 && (os.Args[1] == "inspect-identity" || os.Args[1] == "audit-container") {
		if err := inspectIdentity(os.Args[2], os.Args[1] == "audit-container"); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "install" {
		log.Fatal(protocol.Install(context.Background(), protocol.Socket, os.Stdout))
	}
	if len(os.Args) == 3 && os.Args[1] == nodeconfig.Command {
		if err := nodeconfig.Main(context.Background(), os.Stdin, os.Args[2]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && slices.Contains([]string{"server-update", "edge-update", "verify-update", "imageguard"}, os.Args[1]) {
		root := updateCommands()
		root.AddCommand(imageguardCommands())
		if root.Execute() != nil {
			os.Exit(1)
		}
		return
	}
	enableNRI := flag.Bool("imageguard-nri", false, "register ImageGuard on the local NRI socket")
	gid := flag.Uint64("operator-gid", 0, "non-root GID that may open the agent socket")
	allowed := flag.String("node-config-policy-allowed-paths", "/run", "comma-separated directories that a NodeConfigPolicy may write to")
	flag.Parse()
	if os.Geteuid() != 0 || *gid == 0 || *gid >= 1<<31 {
		log.Fatal("require root and a valid non-root operator GID")
	}
	if err := startNext(); err != nil {
		log.Printf("staying on this agent: %v", err)
	}
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		log.Fatal(err)
	}
	id, err := uuid.Parse(strings.TrimSpace(string(data)))
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var connected atomic.Bool
	// Without the NRI plugin the registry stays empty and identifies no caller.
	var peers peer.Registry
	if *enableNRI {
		exe, e := os.Executable()
		if e != nil {
			log.Fatal(e)
		}
		go (nri.Plugin{Executable: exe, Connected: &connected, Peers: &peers}).Run(ctx)
	}
	// systemd owns the runtime directory and removes stale sockets on restart.
	l, err := net.Listen("unix", protocol.Socket)
	if err != nil {
		log.Fatal(err)
	}
	if err = os.Chown(protocol.Socket, 0, int(*gid)); err != nil {
		log.Fatal(err)
	}
	if err = os.Chmod(protocol.Socket, 0660); err != nil {
		log.Fatal(err)
	}
	configure := func(ctx context.Context, files []protocol.NodeConfigFile) ([]protocol.NodeConfigFailure, error) {
		return nodeconfig.Run(ctx, nodeconfig.Request{Allowed: strings.Split(*allowed, ","), Files: files})
	}
	if err = rpc.Serve(ctx, l, peers.Identify, install, configure, protocol.Status{BootID: id, Version: version, Kairos: kairosVersion()}, k3s.PolicyPath(), connected.Load); err != nil {
		log.Fatal(err)
	}
}

// kairosVersion returns the Kairos release that built this host image. The other
// version keys in the file belong to our own image.
func kairosVersion() string {
	data, _ := os.ReadFile("/etc/kairos-release")
	for line := range strings.Lines(string(data)) {
		if value, ok := strings.CutPrefix(line, "KAIROS_INIT_VERSION="); ok {
			return strings.Trim(strings.TrimSpace(value), `"`)
		}
	}
	return ""
}
