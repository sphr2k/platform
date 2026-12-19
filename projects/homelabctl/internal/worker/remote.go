package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"time"

	rig "github.com/k0sproject/rig/v2"
	"github.com/k0sproject/rig/v2/cmd"
	"github.com/k0sproject/rig/v2/remotefs"
	"github.com/k0sproject/rig/v2/sh"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/redact"
	"k8s.io/client-go/tools/clientcmd"
)

type hostOps struct {
	client *rig.Client
	fs     remotefs.FS
}

func (r *Runner) hostPhase(ctx context.Context, n config.Node, address string, request hostOptions) (string, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client, cleanup, err := r.SSH.Rig(ctx, address, n.Auth.Username)
	if err != nil {
		return "", err
	}
	var once sync.Once
	closeConn := func() { once.Do(cleanup) }
	stop := context.AfterFunc(ctx, closeConn)
	defer func() { stop(); closeConn() }()
	sudo := client.Sudo()
	host := &hostOps{client: sudo, fs: sudo.FS()}
	var result any = map[string]bool{"ok": true}
	switch request.Action {
	case hostInstall:
		err = host.installHostTools(ctx, request)
	case hostPrepare:
		err = host.prepareHost(ctx, request)
	case hostCheckpoint:
		err = host.checkpointHost(ctx)
	case hostActivate:
		err = host.activateHost(ctx, request.Components)
	case hostRecover:
		err = host.recoverHost(ctx, request.Components)
	case hostFabrikBootstrap:
		result, err = host.bootstrapHostFabrik(ctx, request)
	case hostCsr:
		result, err = host.hostCSR(ctx, request.Node.Name)
	case hostEnroll:
		err = host.installHostEnrollment(ctx, request)
	default:
		err = fmt.Errorf("unknown lifecycle phase %s", request.Action)
	}
	if err != nil {
		redactor := redact.New(request.GitHubToken)
		if c, e := clientcmd.Load([]byte(request.Kubeconfig)); e == nil {
			for _, a := range c.AuthInfos {
				redactor.Add(a.Token)
			}
		}
		return "", fmt.Errorf("%s phase failed: %s", request.Action, redactor.String(err.Error()))
	}
	data, err := json.Marshal(result)
	return string(data), err
}

func (h *hostOps) command(ctx context.Context, env []string, name string, args ...string) (string, error) {
	command := sh.Command(name, args...)
	var options []cmd.ExecOption
	var token string
	var publicEnv []string
	for _, value := range env {
		if value, ok := strings.CutPrefix(value, "MISE_GITHUB_TOKEN="); ok {
			token = value
		} else {
			publicEnv = append(publicEnv, value)
		}
	}
	if len(publicEnv) > 0 {
		command = sh.Command("env", publicEnv...) + " " + command
	}
	if token != "" {
		// One fixed environment bridge keeps the token in SSH stdin, outside command arguments.
		command = "IFS= read -r MISE_GITHUB_TOKEN; export MISE_GITHUB_TOKEN; exec " + command
		options = append(options, cmd.StdinString(token+"\n"), cmd.Redact(token))
	}
	out, err := h.client.ExecOutputContext(ctx, command, options...)
	return strings.TrimSpace(out), err
}

func (h *hostOps) writeFile(path string, data []byte, mode fs.FileMode) error {
	return remotefs.WriteFileAtomic(h.fs, path, data, mode)
}
