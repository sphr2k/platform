package homelab

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/hostrecovery"
	authentication "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

type fabrikRecoveryAccess struct {
	operation string
	server    string
	ca        []byte
	api       kubernetes.Interface
}

func prepareFabrikRecovery(ctx context.Context, kubeconfig string, plan hostrecovery.Plan) (*fabrikRecoveryAccess, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		rules.ExplicitPath = kubeconfig
	}
	config, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{}).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("Fabrik recovery requires safe API/journal coordination: %w", err)
	}
	config.Timeout = 20 * time.Second
	if err = rest.LoadTLSFiles(config); err != nil {
		return nil, err
	}
	if config.Insecure || len(config.CAData) == 0 {
		return nil, errors.New("Fabrik recovery requires explicit verified API CA data")
	}
	api, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, err
	}
	node, err := api.CoreV1().Nodes().Get(ctx, plan.Node, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	if string(node.UID) != plan.NodeUID || node.Status.NodeInfo.BootID != plan.BootID {
		return nil, errors.New("Fabrik recovery node identity/boot differs from API")
	}
	lease, err := api.CoordinationV1().Leases("homelab-system").Get(ctx, "fabrik-host-op-"+plan.NodeUID, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	var record struct {
		Ref          json.RawMessage `json:"ref"`
		Desired      json.RawMessage `json:"desired"`
		Phase        string          `json:"phase"`
		StageReceipt *struct {
			ExecutableSHA256 string `json:"executableSHA256"`
		} `json:"stageReceipt"`
	}
	if err = json.Unmarshal([]byte(lease.Annotations["fabrik.homelab.sphr2k.io/operation"]), &record); err != nil {
		return nil, err
	}
	if record.Phase != "Committing" || record.StageReceipt == nil || record.StageReceipt.ExecutableSHA256 != plan.Artifact.ExpectedSHA256 {
		return nil, errors.New("Fabrik journal does not authorize this executable commit; refusing independent activation")
	}
	global, err := api.CoordinationV1().Leases("homelab-system").Get(ctx, "fabrik-host-upgrade", metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	var reference, grant any
	if err = json.Unmarshal(record.Ref, &reference); err != nil {
		return nil, err
	}
	if err = json.Unmarshal([]byte(global.Annotations["fabrik.homelab.sphr2k.io/operation"]), &grant); err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(reference, grant) {
		return nil, errors.New("Fabrik global grant does not authorize this recovery")
	}
	raw, err := json.Marshal(struct {
		Operation json.RawMessage `json:"operation"`
		Desired   json.RawMessage `json:"desired"`
		ClusterID string          `json:"clusterID"`
	}{record.Ref, record.Desired, plan.ClusterID})
	if err != nil {
		return nil, err
	}
	plan.FabrikOperation = base64.RawURLEncoding.EncodeToString(raw)
	if err = plan.ValidateFabrikOperation(); err != nil {
		return nil, err
	}
	return &fabrikRecoveryAccess{operation: plan.FabrikOperation, server: config.Host, ca: config.CAData, api: api}, nil
}

func (access *fabrikRecoveryAccess) credentials(ctx context.Context) ([]byte, error) {
	request := &authentication.TokenRequest{Spec: authentication.TokenRequestSpec{ExpirationSeconds: new(int64(600))}}
	token, err := access.api.CoreV1().ServiceAccounts("homelab-system").CreateToken(ctx, "fabrik-host-lifecycle", request, metav1.CreateOptions{})
	if err != nil {
		return nil, err
	}
	if token.Status.Token == "" || !token.Status.ExpirationTimestamp.After(time.Now()) || token.Status.ExpirationTimestamp.After(time.Now().Add(15*time.Minute)) {
		return nil, errors.New("Fabrik recovery requires a short-lived API token")
	}
	return json.Marshal(struct {
		Server string `json:"server"`
		CAData []byte `json:"caData"`
		Token  string `json:"token"`
	}{access.server, access.ca, token.Status.Token})
}
