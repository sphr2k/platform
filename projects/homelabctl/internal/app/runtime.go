// Package app composes production and test runtimes for homelabctl commands.
package app

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	neturl "net/url"

	hcloudapi "github.com/hetznercloud/hcloud-go/v2/hcloud"
	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	esxibackend "github.com/sphr2k/platform/projects/homelabctl/internal/backend/esxi"
	hcloudbackend "github.com/sphr2k/platform/projects/homelabctl/internal/backend/hcloud"
	ocibackend "github.com/sphr2k/platform/projects/homelabctl/internal/backend/oci"
	spotbackend "github.com/sphr2k/platform/projects/homelabctl/internal/backend/spot"
	"github.com/sphr2k/platform/projects/homelabctl/internal/bootstrap"
	"github.com/sphr2k/platform/projects/homelabctl/internal/cli"
	"github.com/sphr2k/platform/projects/homelabctl/internal/cloudinit"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/credentials"
	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
	"github.com/sphr2k/platform/projects/homelabctl/internal/node"
	"github.com/sphr2k/platform/projects/homelabctl/internal/orchestrator"
	"github.com/sphr2k/platform/projects/homelabctl/internal/ssh"
	"github.com/sphr2k/platform/projects/homelabctl/internal/status"
	"github.com/sphr2k/platform/projects/homelabctl/internal/worker"
	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/vim25/soap"
)

// Runtime is the composed production (or fake) command runtime.
type Runtime struct {
	Config    *bootstrap.Config
	Node      config.Node
	Creator   *node.Creator
	Replacer  *node.Replacer
	Applier   *node.Applier
	Status    *status.Checker
	Bootstrap *bootstrap.Runner
	Redactor  interface{ String(string) string }
}

// Factory builds a runtime for one invocation.
type Factory func(ctx context.Context, opts cli.Options, declared config.Node, cfg *bootstrap.Config, stdout io.Writer) (*Runtime, error)

// Compose is the production factory.
func Compose(ctx context.Context, opts cli.Options, declared config.Node, cfg *bootstrap.Config, stdout io.Writer) (*Runtime, error) {
	if opts.Kind == cli.KindNodeApply && declared.Provider == config.ProviderOCI {
		return nil, fmt.Errorf("managed OKE worker uses plan/apply oke")
	}
	if err := verifyAPI(ctx, opts.Kubeconfig); err != nil {
		return nil, err
	}

	logger := bootstrapLogger{w: stdout}
	kubeClient, err := kube.NewFromKubeconfig(opts.Kubeconfig)
	if err != nil {
		return nil, err
	}

	var provider node.Provider
	hostOnly := opts.Kind == cli.KindNodeApply && (opts.Enroll || declared.Lifecycle == config.LifecyclePet)
	if opts.Kind != cli.KindClusterBootstrap && !hostOnly {
		provider, err = providerFor(ctx, declared, kubeClient)
		if err != nil {
			return nil, err
		}
	}

	sshClient := &ssh.Client{Port: declared.Auth.Port, User: declared.Auth.Username, PublicKey: declared.Auth.SSHPublicKey, IgnoreHostKey: true}
	renderer := cloudinit.NewNodeRenderer(os.DirFS(cfg.RepoRoot))
	platform, err := config.LoadFile(cfg.PlatformFile)
	if err != nil {
		return nil, err
	}
	target, _ := platform.TargetConfig(cfg.Target)
	port := target.ControlPlane.APIPort
	if port == 0 {
		port = 443
	}
	publicAPI := fmt.Sprintf("https://%s:%d", target.ControlPlane.APIFQDN, port)
	workerRunner := &worker.Runner{ExpectedAPI: publicAPI, Files: os.DirFS(cfg.RepoRoot), SSH: sshClient, Kube: kubeClient, APIVersion: cfg.KubernetesVersion, Recover: opts.Recover, Enroll: opts.Enroll || opts.Kind == cli.KindNodeCreate || opts.Kind == cli.KindNodeReplace, Timeout: opts.Timeout}
	creator := &node.Creator{
		HostOnly:   hostOnly,
		Worker:     workerRunner,
		Provider:   provider,
		Renderer:   renderer,
		SSH:        sshClient,
		HostConfig: workerRunner,
		Kube:       kubeClient,
		Timeout:    opts.Timeout,
	}
	replacer := &node.Replacer{
		Creator: *creator,
		In:      os.Stdin,
		Out:     os.Stderr,
		IsTTY:   node.DetectTTY(os.Stdin.Fd()),
	}
	applier := &node.Applier{Replacer: *replacer}
	checker := &status.Checker{
		Provider:        provider,
		Kube:            kubeClient,
		SSH:             sshClient,
		ExpectedKubelet: cfg.KubernetesVersion,
		Timeout:         10 * time.Second,
	}

	interactive := node.DetectTTY(os.Stdin.Fd())
	runner := &bootstrap.Runner{
		Config:      cfg,
		Kube:        &bootstrap.API{Client: kubeClient},
		Doppler:     bootstrap.CLIDopplerResolver{},
		Prompt:      bootstrap.InteractivePrompter{},
		Render:      &bootstrap.GitOpsRenderer{RepoRoot: cfg.RepoRoot},
		Validator:   bootstrap.CLIDopplerValidator{},
		Interactive: interactive,
		Log:         logger,
	}

	return &Runtime{
		Config:    cfg,
		Node:      declared,
		Creator:   creator,
		Replacer:  replacer,
		Applier:   applier,
		Status:    checker,
		Bootstrap: runner,
	}, nil
}

func verifyAPI(ctx context.Context, kubeconfig string) error {
	client, err := kube.NewFromKubeconfig(kubeconfig)
	if err != nil {
		return err
	}
	return client.ServerVersion(ctx)
}

func providerFor(ctx context.Context, declared config.Node, kubeClient *kube.Client) (node.Provider, error) {
	resolver := credentials.DefaultResolver()
	backends := map[config.Provider]backend.Backend{}
	switch declared.Provider {
	case config.ProviderHCloud:
		token, err := resolver.HCloud(ctx, declared.ProviderCredentials.DopplerSecret)
		if err != nil {
			return nil, err
		}
		backends[config.ProviderHCloud] = hcloudbackend.NewClient(hcloudapi.NewClient(hcloudapi.WithToken(token)))
	case config.ProviderSpot:
		token, err := resolver.Spot(ctx, declared.ProviderCredentials.DopplerSecret)
		if err != nil {
			return nil, err
		}
		spot, err := spotbackend.NewClient(ctx, token)
		if err != nil {
			return nil, err
		}
		backends[config.ProviderSpot] = spot
	case config.ProviderESXi:
		creds, err := resolver.ESXi(ctx, declared.ProviderCredentials.DopplerSecret)
		if err != nil {
			return nil, err
		}
		u, err := soap.ParseURL(creds.URL)
		if err != nil {
			return nil, fmt.Errorf("parse ESXi URL: %w", err)
		}
		u.User = neturl.UserPassword(creds.Username, creds.Password)
		client, err := govmomi.NewClient(ctx, u, creds.Insecure)
		if err != nil {
			return nil, fmt.Errorf("esxi client: %w", err)
		}
		backends[config.ProviderESXi] = esxibackend.NewNative(client)
	case config.ProviderOCI:
		values, err := resolver.OCI(ctx, declared.ProviderCredentials.DopplerSecret)
		if err != nil {
			return nil, err
		}
		ociCredentials := ocibackend.Credentials{
			TenancyOCID: values.TenancyOCID, CompartmentOCID: values.CompartmentOCID,
			UserOCID: values.UserOCID, Fingerprint: values.Fingerprint,
			PrivateKey: values.PrivateKey, PrivateKeyPassword: values.PrivateKeyPassword, Region: values.Region,
		}
		client, err := ocibackend.NewSDK(ociCredentials)
		if err != nil {
			return nil, err
		}
		locker, err := ocibackend.NewKubernetesLeaseLocker(kubeClient.Typed(), "homelab-system", "homelabctl-oci-worker")
		if err != nil {
			return nil, err
		}
		backends[config.ProviderOCI] = ocibackend.New(client, locker, ociCredentials)
	default:
		return nil, fmt.Errorf("unsupported provider %q", declared.Provider)
	}
	return orchestrator.NewWithRetry(backends, 90, 2*time.Second), nil
}

type bootstrapLogger struct{ w io.Writer }

func (l bootstrapLogger) Printf(format string, args ...any) {
	fmt.Fprintf(l.w, format+"\n", args...)
}
