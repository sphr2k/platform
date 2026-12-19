package worker

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/hostrecovery"
)

type HostServiceInputs struct {
	PolicySeed        []byte
	FabrikCredentials []byte
}

type HostServiceInstance struct{ Platform, BootID string }

func (h *hostOps) hostServiceInstance(ctx context.Context) (HostServiceInstance, error) {
	osName, err := h.command(ctx, nil, "uname", "-s")
	if err != nil {
		return HostServiceInstance{}, err
	}
	arch, err := h.command(ctx, nil, "uname", "-m")
	if err != nil {
		return HostServiceInstance{}, err
	}
	platform := map[string]string{"x86_64": "linux/amd64", "aarch64": "linux/arm64"}[arch]
	if osName != "Linux" || platform == "" {
		return HostServiceInstance{}, errors.New("host-service recovery requires supported Linux architecture")
	}
	boot, err := h.command(ctx, nil, "cat", "/proc/sys/kernel/random/boot_id")
	if err != nil {
		return HostServiceInstance{}, fmt.Errorf("read host boot identity: %w", err)
	}
	if boot == "" {
		return HostServiceInstance{}, errors.New("host boot identity is empty")
	}
	return HostServiceInstance{Platform: platform, BootID: boot}, nil
}

func (r *Runner) withHostService(ctx context.Context, node config.Node, address string, operation func(*hostOps) error) error {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if address == "" {
		return errors.New("host-service recovery requires explicit management address and Rig transport")
	}
	client, cleanup, err := r.SSH.Rig(ctx, address, node.Auth.Username)
	if err != nil {
		return err
	}
	var once sync.Once
	closeConnection := func() { once.Do(cleanup) }
	stop := context.AfterFunc(ctx, closeConnection)
	defer func() { stop(); closeConnection() }()
	sudo := client.Sudo()
	return operation(&hostOps{client: sudo, fs: sudo.FS()})
}

// InspectHostService reads the current host instance without Kubernetes or host mutation.
func (r *Runner) InspectHostService(ctx context.Context, node config.Node, address string) (HostServiceInstance, error) {
	var instance HostServiceInstance
	err := r.withHostService(ctx, node, address, func(host *hostOps) error {
		var err error
		instance, err = host.hostServiceInstance(ctx)
		return err
	})
	return instance, err
}

// ApplyHostService verifies delivery on the operator before host writes, then
// invokes the canonical installer rather than reproducing its installation steps.
func (r *Runner) ApplyHostService(ctx context.Context, node config.Node, address string, plan hostrecovery.Plan, resolver hostrecovery.Resolver, inputs HostServiceInputs) (string, error) {
	if err := plan.Validate(); err != nil {
		return "", err
	}
	if node.Name != plan.Node {
		return "", errors.New("recovery plan belongs to another node")
	}
	if plan.Product == hostrecovery.Fabrik && (len(inputs.FabrikCredentials) == 0 || len(inputs.FabrikCredentials) > 2<<20) {
		return "", errors.New("Fabrik recovery requires bounded short-lived API credentials")
	}
	if plan.Product == hostrecovery.ImageGuard && plan.Action == hostrecovery.Recover && (len(inputs.PolicySeed) == 0 || len(inputs.PolicySeed) > 2<<20) {
		return "", errors.New("ImageGuard recovery requires a bounded complete policy seed")
	}
	executable, err := resolver.Resolve(ctx, plan.Artifact)
	if err != nil {
		return "", err
	}
	var result string
	err = r.withHostService(ctx, node, address, func(host *hostOps) (err error) {
		observed, err := host.hostServiceInstance(ctx)
		if err != nil {
			return err
		}
		if observed.Platform != plan.Artifact.Platform || observed.BootID != plan.BootID {
			return errors.New("host instance changed since recovery planning")
		}
		directory, err := host.fs.MkdirTemp("/run", "homelabctl-host-service-")
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, host.fs.RemoveAll(directory)) }()
		// Native services already execute from /var/lib; /run may be noexec.
		binaryDirectory, err := host.fs.MkdirTemp("/var/lib", "homelabctl-host-service-")
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, host.fs.RemoveAll(binaryDirectory)) }()
		binary := filepath.Join(binaryDirectory, plan.Artifact.Binary)
		if err = host.writeFile(binary, executable.Bytes, 0755); err != nil {
			return err
		}
		measured, err := host.command(ctx, nil, "sha256sum", binary)
		if err != nil {
			return err
		}
		fields := strings.Fields(measured)
		if len(fields) != 2 || fields[0] != executable.SHA256 {
			return errors.New("transferred installer executable hash mismatch")
		}
		if plan.Product == hostrecovery.Fabrik {
			credentialsPath := filepath.Join(directory, "api-credentials.json")
			if err = host.writeFile(credentialsPath, inputs.FabrikCredentials, 0600); err != nil {
				return err
			}
			result, err = host.command(ctx, nil, "setpriv", "--regid=20011", "--clear-groups", binary, "dataplane", "recover", "--lifecycle-operation="+plan.FabrikOperation, "--credentials-file="+credentialsPath, "--executable-sha256="+executable.SHA256, "--boot-id="+plan.BootID)
			return err
		}
		args := []string{"remove", "--host-root=/"}
		var operation string
		if plan.Action == hostrecovery.Recover {
			operation, err = plan.OperationID()
			if err != nil {
				return err
			}
			args = []string{"--host-root=/", "--cluster-id=" + plan.ClusterID, "--node-uid=" + plan.NodeUID, "--artifact-ref=" + plan.Artifact.TargetReference, "--executable-sha256=" + executable.SHA256, "--operation-id=" + operation}
			if plan.Product == hostrecovery.ImageGuard {
				seedPath := filepath.Join(directory, "policies.yaml")
				if err = host.writeFile(seedPath, inputs.PolicySeed, 0600); err != nil {
					return err
				}
				args = append([]string{"install"}, append(args, "--node-name="+plan.Node, "--policy-seed="+seedPath)...)
			} else {
				args = append([]string{"node-agent-install"}, args...)
			}
		}
		if _, err = host.command(ctx, nil, binary, args...); err != nil {
			return err
		}
		if plan.Action == hostrecovery.Remove {
			result = "ImageGuard removal completed through the canonical installer"
			return nil
		}
		statusArgs := []string{"--cluster-id=" + plan.ClusterID, "--node-uid=" + plan.NodeUID, "--artifact-ref=" + plan.Artifact.TargetReference, "--executable-sha256=" + executable.SHA256, "--operation-id=" + operation, "--boot-id=" + plan.BootID}
		if plan.Product == hostrecovery.ImageGuard {
			statusArgs = append([]string{"status", "--node-name=" + plan.Node}, statusArgs...)
		} else {
			statusArgs = append([]string{"node-agent-status"}, statusArgs...)
		}
		result, err = host.command(ctx, nil, binary, statusArgs...)
		return err
	})
	return result, err
}
