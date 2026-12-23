// Package peer identifies the Kubernetes container behind a local connection.
// The kernel names the connecting process and its cgroup names the container, so
// the check also holds for pods in a user namespace, whose UIDs are remapped.
package peer

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// Container is the identity that the container runtime reports through NRI.
type Container struct {
	Namespace string
	Name      string
}

// Operator reads the status and delivers the policy. Installer only asks for an
// agent update.
var (
	Operator  = Container{Namespace: "platform-operator", Name: "operator"}
	Installer = Container{Namespace: "platform-operator", Name: "agent-installer"}
)

// Caller is a known container and its runtime ID.
type Caller struct {
	ID string
	Container
}

// Registry maps runtime container IDs to their identity.
type Registry struct {
	mu         sync.RWMutex
	containers map[string]Container
}

// Replace drops all known containers and stores the given ones.
func (r *Registry) Replace(containers map[string]Container) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.containers = containers
}

// Add stores one container.
func (r *Registry) Add(id string, c Container) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.containers == nil {
		r.containers = map[string]Container{}
	}
	r.containers[id] = c
}

// Remove forgets one container.
func (r *Registry) Remove(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.containers, id)
}

// Get returns the identity of one container.
func (r *Registry) Get(id string) (Container, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.containers[id]
	return c, ok
}

// Identify names the container whose process opened the connection.
func (r *Registry) Identify(c net.Conn) (Caller, error) {
	cgroup, err := peerCgroup(c)
	if err != nil {
		return Caller{}, err
	}
	return r.identify(cgroup)
}

func (r *Registry) identify(cgroup string) (Caller, error) {
	id, err := containerID(cgroup)
	if err != nil {
		return Caller{}, err
	}
	got, ok := r.Get(id)
	if !ok {
		return Caller{}, fmt.Errorf("unknown container %s", id)
	}
	return Caller{ID: id, Container: got}, nil
}

// peerCgroup returns the cgroup file of the process that opened the connection.
func peerCgroup(c net.Conn) (string, error) {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return "", errors.New("expected Unix connection")
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return "", err
	}
	var pidfd int
	var inner error
	if err := raw.Control(func(fd uintptr) {
		pidfd, inner = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	}); err != nil {
		return "", err
	}
	if inner != nil {
		return "", fmt.Errorf("peer pidfd: %w", inner)
	}
	defer func() { _ = unix.Close(pidfd) }()
	pid, err := pidOf(pidfd)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", err
	}
	// The kernel cannot reuse the PID while the pidfd still reports it, so an
	// unchanged value proves that the cgroup belongs to the peer.
	if again, err := pidOf(pidfd); err != nil || again != pid {
		return "", errors.New("peer exited during identification")
	}
	return string(data), nil
}

// pidOf reads the PID behind a pidfd. The kernel reports -1 once it was reaped.
func pidOf(pidfd int) (int, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", pidfd))
	if err != nil {
		return 0, err
	}
	for line := range strings.Lines(string(data)) {
		value, ok := strings.CutPrefix(line, "Pid:")
		if !ok {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			return 0, err
		}
		if pid <= 0 {
			return 0, errors.New("peer exited")
		}
		return pid, nil
	}
	return 0, errors.New("descriptor is not a pidfd")
}

// containerID extracts the container from a cgroup v2 path as created by
// containerd with the systemd driver. It takes the outermost container scope,
// because a container may create cgroups of any name below its own.
func containerID(cgroup string) (string, error) {
	path, ok := strings.CutPrefix(strings.TrimSpace(cgroup), "0::/kubepods.slice/")
	if !ok {
		return "", errors.New("peer is not a Kubernetes container")
	}
	for part := range strings.SplitSeq(path, "/") {
		id, ok := strings.CutPrefix(part, "cri-containerd-")
		if !ok {
			continue
		}
		if id, ok = strings.CutSuffix(id, ".scope"); ok && id != "" {
			return id, nil
		}
		break
	}
	return "", errors.New("peer cgroup names no container")
}
