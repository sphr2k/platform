package spot

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/k0sproject/rig/v2/remotefs"
	v1 "github.com/rackspace-spot/spot-go-sdk/api/v1"
	"github.com/sphr2k/platform/projects/homelabctl/internal/backend"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/ssh"
)

type API interface {
	GetVMPool(context.Context, string, string) (*v1.VMPool, error)
	GetServerClass(context.Context, string) (*v1.ServerClass, error)
	CreateVMPool(context.Context, string, v1.VMPool) error
	UpdateVMPool(context.Context, string, v1.VMPool) error
	DeleteVMPool(context.Context, string, string) error
	GetVMCloudSpace(context.Context, string, string) (*v1.VMCloudSpace, error)
}

type Backend struct {
	api API
}

func New(api API) *Backend {
	return &Backend{api: api}
}

func NewClient(ctx context.Context, token string) (*Backend, error) {
	client, err := v1.NewSpotClient(&v1.Config{RefreshToken: token})
	if err != nil {
		return nil, fmt.Errorf("spot client: %w", err)
	}
	if _, err := client.Authenticate(ctx); err != nil {
		return nil, fmt.Errorf("spot authenticate: %w", err)
	}
	return New(&liveAPI{client: client}), nil
}

type liveAPI struct {
	client *v1.RackspaceSpotClient
}

func (a *liveAPI) GetVMPool(ctx context.Context, org, name string) (*v1.VMPool, error) {
	return a.client.GetVMPool(ctx, org, name)
}

func (a *liveAPI) GetServerClass(ctx context.Context, name string) (*v1.ServerClass, error) {
	return a.client.GetServerClass(ctx, name)
}

func (a *liveAPI) DeleteVMPool(ctx context.Context, org, name string) error {
	return a.client.DeleteVMPool(ctx, org, name)
}

func (a *liveAPI) UpdateVMPool(ctx context.Context, org string, pool v1.VMPool) error {
	return a.client.UpdateVMPool(ctx, org, pool)
}

func (a *liveAPI) GetVMCloudSpace(ctx context.Context, org, name string) (*v1.VMCloudSpace, error) {
	return a.client.GetVMCloudSpace(ctx, org, name)
}

func (a *liveAPI) CreateVMPool(ctx context.Context, org string, pool v1.VMPool) error {
	exists, orgID, err := a.client.GetOrgID(ctx, org)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("organization %q not found", org)
	}
	if _, err := a.client.Authenticate(ctx); err != nil {
		return fmt.Errorf("spot authenticate: %w", err)
	}
	body, err := json.Marshal(map[string]any{
		"apiVersion": "ngpc.rxt.io/v1",
		"kind":       "VMPool",
		"metadata": map[string]any{
			"name":      pool.Name,
			"namespace": orgID,
			"labels": map[string]string{
				"ngpc.rxt.io/vmcloudspace": pool.VMCloudSpace,
			},
		},
		"spec": map[string]any{
			"bidPrice":     pool.BidPrice,
			"desired":      pool.Desired,
			"poolType":     pool.PoolType,
			"serverClass":  pool.ServerClass,
			"vmCloudSpace": pool.VMCloudSpace,
			"vmCloudSpaceRef": map[string]string{
				"name": pool.VMCloudSpace,
			},
			"vmImage": pool.VMImage,
		},
	})
	if err != nil {
		return err
	}
	url := strings.TrimRight(a.client.BaseURL, "/") + "/apis/ngpc.rxt.io/v1/namespaces/" + orgID + "/vmpools"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.client.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("create vm pool: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

func (b *Backend) Inspect(ctx context.Context, node config.Node) (backend.State, error) {
	pool, err := b.api.GetVMPool(ctx, node.Placement.Org, node.Placement.Pool)
	if err != nil {
		if isNotFound(err) {
			return backend.State{Name: node.Name}, nil
		}
		return backend.State{}, err
	}
	server, err := b.assignedServer(ctx, node)
	if err != nil {
		return backend.State{}, err
	}
	state := backend.State{
		Exists:   true,
		Name:     pool.Name,
		Type:     pool.ServerClass,
		Location: node.Placement.Location,
		Image:    pool.VMImage,
		Status:   pool.BidStatus,
		BidPrice: pool.BidPrice,
	}
	if !pool.CreationTimestamp.IsZero() {
		state.Created = pool.CreationTimestamp.UTC().Format(time.RFC3339)
	}
	if server != nil {
		state.ID = server.ServerName
		state.IPv4 = server.IPAddress
		if server.State != "" {
			state.Status = server.State
		} else if server.IPAddress != "" {
			state.Status = "running"
		}
		if server.ServerClassName != "" {
			state.Type = server.ServerClassName
		}
	}
	return state, nil
}

func (b *Backend) Create(ctx context.Context, node config.Node, userData string) (backend.CreateResult, error) {
	if err := rejectPathUserData(userData); err != nil {
		return backend.CreateResult{}, err
	}
	if err := b.api.CreateVMPool(ctx, node.Placement.Org, v1.VMPool{
		Name:         node.Placement.Pool,
		Org:          node.Placement.Org,
		VMCloudSpace: node.Placement.Cloudspace,
		ServerClass:  node.Placement.ServerType,
		Desired:      1,
		BidPrice:     node.Placement.BidPrice,
		PoolType:     "spot",
		VMImage:      node.Image.Name,
	}); err != nil {
		return backend.CreateResult{}, fmt.Errorf("create vm pool: %w", err)
	}
	server, err := b.waitAssigned(ctx, node)
	if err != nil {
		return backend.CreateResult{}, err
	}
	if err := applyCloudInit(ctx, node, server.IPAddress, userData); err != nil {
		return backend.CreateResult{}, err
	}
	return backend.CreateResult{ProviderID: server.ServerName, PublicIPv4: server.IPAddress}, nil
}

// BootstrapExisting installs homelab cloud-init on the server currently
// assigned to an existing Spot pool. The pool and its address stay intact.
func (b *Backend) BootstrapExisting(ctx context.Context, node config.Node, userData string) (backend.CreateResult, error) {
	if err := rejectPathUserData(userData); err != nil {
		return backend.CreateResult{}, err
	}
	server, err := b.assignedServer(ctx, node)
	if err != nil {
		return backend.CreateResult{}, err
	}
	if server == nil || server.IPAddress == "" {
		return backend.CreateResult{}, fmt.Errorf("spot pool %q has no assigned server", node.Placement.Pool)
	}
	if err := applyCloudInit(ctx, node, server.IPAddress, userData); err != nil {
		return backend.CreateResult{}, err
	}
	return backend.CreateResult{ProviderID: server.ServerName, PublicIPv4: server.IPAddress}, nil
}

// AssessRecovery reads the pool assignment and current server class market
// price before recovery is allowed to mutate Kubernetes state.
func (b *Backend) AssessRecovery(ctx context.Context, node config.Node) (backend.RecoveryAssessment, error) {
	pool, err := b.api.GetVMPool(ctx, node.Placement.Org, node.Placement.Pool)
	if err != nil {
		return backend.RecoveryAssessment{}, fmt.Errorf("get Spot pool %q: %w", node.Placement.Pool, err)
	}
	space, err := b.api.GetVMCloudSpace(ctx, node.Placement.Org, node.Placement.Cloudspace)
	if err != nil {
		return backend.RecoveryAssessment{}, fmt.Errorf("get vm cloudspace %q recovery status: %w", node.Placement.Cloudspace, err)
	}
	server := assignedServer(space, node.Placement.Pool)
	class, err := b.api.GetServerClass(ctx, node.Placement.ServerType)
	if err != nil {
		return backend.RecoveryAssessment{}, fmt.Errorf("get Spot server class %q market price: %w", node.Placement.ServerType, err)
	}
	return backend.RecoveryAssessment{
		Assigned:          server != nil && server.IPAddress != "",
		BidStatus:         pool.BidStatus,
		WonCount:          pool.WonCount,
		Desired:           pool.Desired,
		PoolBid:           pool.BidPrice,
		MarketPrice:       class.CurrentMarketPricePerHour,
		CloudspaceStatus:  space.Status,
		CloudspaceMessage: space.Message,
	}, nil
}

func (b *Backend) CheckRecovery(ctx context.Context, node config.Node) error {
	assessment, err := b.AssessRecovery(ctx, node)
	if err != nil {
		return err
	}
	if assessment.Assigned {
		return nil
	}
	return noWinningBidError(node, assessment)
}

func noWinningBidError(node config.Node, assessment backend.RecoveryAssessment) error {
	if assessment.WonCount < assessment.Desired || !strings.EqualFold(assessment.BidStatus, "Fulfilled") {
		bid, bidErr := spotPriceNumber(assessment.PoolBid)
		market, marketErr := spotPriceNumber(assessment.MarketPrice)
		if bidErr == nil && marketErr == nil && bid < market {
			return fmt.Errorf("Spot pool %q has no assigned server to recover: cloudspace status %q (%s), bid status %s, won %d/%d, API bid %s (declared placement.bidPrice %s) is below current market %s/hr; raise the declared bid and retry",
				node.Placement.Pool, assessment.CloudspaceStatus, assessment.CloudspaceMessage, assessment.BidStatus, assessment.WonCount, assessment.Desired, assessment.PoolBid, node.Placement.BidPrice, assessment.MarketPrice)
		}
		return fmt.Errorf("Spot pool %q has no assigned server to recover: cloudspace status %q (%s), bid status %s, won %d/%d, API bid %s (declared placement.bidPrice %s), current market %s/hr; no winning capacity is assigned, check the Spot auction and retry when the pool wins",
			node.Placement.Pool, assessment.CloudspaceStatus, assessment.CloudspaceMessage, assessment.BidStatus, assessment.WonCount, assessment.Desired, assessment.PoolBid, node.Placement.BidPrice, assessment.MarketPrice)
	}
	return fmt.Errorf("Spot pool %q reports bid status %s and won %d/%d but has no assigned server; refusing to remove stale Kubernetes state",
		node.Placement.Pool, assessment.BidStatus, assessment.WonCount, assessment.Desired)
}

func spotPriceNumber(value string) (float64, error) {
	return strconv.ParseFloat(strings.TrimPrefix(strings.TrimSpace(value), "$"), 64)
}

func (b *Backend) Delete(ctx context.Context, node config.Node) error {
	if err := b.api.DeleteVMPool(ctx, node.Placement.Org, node.Placement.Pool); err != nil && !isNotFound(err) {
		return err
	}
	for {
		_, err := b.api.GetVMPool(ctx, node.Placement.Org, node.Placement.Pool)
		if isNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("timeout waiting for vm pool %s to delete: %w", node.Placement.Pool, ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
}

func (b *Backend) Verify(ctx context.Context, node config.Node) error {
	state, err := b.Inspect(ctx, node)
	if err != nil {
		return err
	}
	if !state.Exists {
		return fmt.Errorf("spot pool %q not found", node.Placement.Pool)
	}
	if state.IPv4 == "" {
		return fmt.Errorf("spot pool %q has no assigned public IPv4", node.Placement.Pool)
	}
	switch strings.ToLower(state.Status) {
	case "running", "ready", "":
		return nil
	default:
		return fmt.Errorf("spot server %q status is %s, want running", state.ID, state.Status)
	}
}

func (b *Backend) Update(ctx context.Context, node config.Node) error {
	pool, err := b.api.GetVMPool(ctx, node.Placement.Org, node.Placement.Pool)
	if err != nil {
		return err
	}
	desired := pool.Desired
	if desired < 1 {
		desired = 1
	}
	return b.api.UpdateVMPool(ctx, node.Placement.Org, v1.VMPool{
		Name:     node.Placement.Pool,
		Desired:  desired,
		BidPrice: node.Placement.BidPrice,
	})
}

func (b *Backend) assignedServer(ctx context.Context, node config.Node) (*v1.VMAssignedServer, error) {
	space, err := b.api.GetVMCloudSpace(ctx, node.Placement.Org, node.Placement.Cloudspace)
	if err != nil {
		return nil, fmt.Errorf("get vm cloudspace %q: %w", node.Placement.Cloudspace, err)
	}
	return assignedServer(space, node.Placement.Pool), nil
}

func assignedServer(space *v1.VMCloudSpace, poolName string) *v1.VMAssignedServer {
	if space == nil {
		return nil
	}
	for _, server := range space.AssignedServers {
		if server.NodePoolName == poolName {
			copy := server
			return &copy
		}
	}
	return nil
}

func (b *Backend) waitAssigned(ctx context.Context, node config.Node) (*v1.VMAssignedServer, error) {
	for {
		server, err := b.assignedServer(ctx, node)
		if err != nil {
			return nil, err
		}
		if server != nil && server.IPAddress != "" {
			return server, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("timeout waiting for spot assignment on pool %s: %w", node.Placement.Pool, ctx.Err())
		case <-time.After(5 * time.Second):
		}
	}
}

// applyCloudInit writes NoCloud seed files through the same Rig remote filesystem
// used by the worker lifecycle. Uploads are atomic and restricted to root.
func applyCloudInit(ctx context.Context, node config.Node, ip, userData string) error {
	client := &ssh.Client{Port: node.Auth.Port, User: node.Auth.Username, PublicKey: node.Auth.SSHPublicKey, IgnoreHostKey: true}
	for {
		if err := client.Reachable(ctx, ip, node.Auth.Username, 10*time.Second); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("timeout waiting for ssh on %s: %w", ip, ctx.Err())
		case <-time.After(5 * time.Second):
		}
	}
	phaseCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	rigClient, closeConn, err := client.Rig(phaseCtx, ip, node.Auth.Username)
	if err != nil {
		return fmt.Errorf("connect for cloud-init: %w", err)
	}
	defer closeConn()
	// A reboot may cause the server to close the connection before the
	// command returns. Always release the session on cancellation as well.
	stop := context.AfterFunc(phaseCtx, closeConn)
	defer stop()
	host := rigClient.Sudo()
	if err := uploadNoCloudSeed(host.FS(), []byte(userData)); err != nil {
		return fmt.Errorf("upload cloud-init: %w", err)
	}
	seed := "cloud-init clean --logs && nohup reboot >/dev/null 2>&1 &"
	if _, err := host.ExecOutputContext(phaseCtx, seed); err != nil && !isSSHDisconnect(err) {
		return fmt.Errorf("seed cloud-init: %w", err)
	}
	return nil
}

func uploadNoCloudSeed(fs remotefs.FS, userData []byte) error {
	const root = "/var/lib/cloud/seed/nocloud"
	for _, file := range []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{root + "/user-data", userData, 0600},
		{root + "/meta-data", []byte("instance-id: iid-homelab\n"), 0644},
		{"/etc/cloud/cloud.cfg.d/99-homelab-seed.cfg", []byte("datasource_list: [ NoCloud, None ]\n"), 0644},
	} {
		if err := remotefs.WriteFileAtomic(fs, file.path, file.data, file.mode); err != nil {
			return fmt.Errorf("write %s: %w", file.path, err)
		}
	}
	return nil
}

func isSSHDisconnect(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection reset") || strings.Contains(msg, "eof") || strings.Contains(msg, "broken pipe")
}

func isNotFound(err error) bool {
	if err == nil {
		return false
	}
	if v1.IsNotFound(err) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "not found")
}

func rejectPathUserData(userData string) error {
	trimmed := strings.TrimSpace(userData)
	if trimmed == "" {
		return fmt.Errorf("user-data is empty")
	}
	if !strings.HasPrefix(trimmed, "#cloud-config") {
		if _, err := os.Stat(trimmed); err == nil {
			return fmt.Errorf("user-data must be cloud-config content, not a filesystem path")
		}
		if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "./") || strings.HasPrefix(trimmed, "../") {
			return fmt.Errorf("user-data must be cloud-config content, not a filesystem path")
		}
	}
	return nil
}
