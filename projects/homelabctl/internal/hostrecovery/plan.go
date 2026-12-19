package hostrecovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type Product string
type Action string

const (
	ImageGuard   Product = "imageguard"
	Fabrik       Product = "fabrik"
	MediaStorage Product = "mediastorage"
	Recover      Action  = "recover"
	Remove       Action  = "remove"
)

// Plan is an explicit operator request. Ordinary reconciliation does not create it.
// TargetReference identifies the normal installer image; Reference only delivers
// its identical executable and must never replace the installation identity.
type Plan struct {
	FabrikOperation string  `json:"fabrikOperation,omitempty"`
	Node            string  `json:"node"`
	NodeUID         string  `json:"nodeUID"`
	ClusterID       string  `json:"clusterID"`
	BootID          string  `json:"bootID"`
	Product         Product `json:"product"`
	Action          Action  `json:"action"`
	Artifact        Request `json:"artifact"`
}

func (plan Plan) Validate() error {
	for _, value := range []string{plan.Node, plan.NodeUID, plan.ClusterID, plan.BootID} {
		if value == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n") {
			return errors.New("recovery requires explicit node, node UID, cluster and current boot identity")
		}
	}
	binary := ""
	switch plan.Product {
	case ImageGuard:
		binary = "imageguard"
	case Fabrik:
		binary = "fabrik"
	case MediaStorage:
		binary = "mediastorage-controller"
	default:
		return fmt.Errorf("unsupported host-service product %q", plan.Product)
	}
	if plan.Action != Recover && !(plan.Action == Remove && plan.Product == ImageGuard) {
		return fmt.Errorf("unsupported %s host-service action %q", plan.Product, plan.Action)
	}
	if plan.Artifact.Binary != binary {
		return fmt.Errorf("%s recovery requires canonical executable %s", plan.Product, binary)
	}
	if err := plan.Artifact.Validate(); err != nil {
		return err
	}
	if plan.Product == Fabrik {
		return plan.ValidateFabrikOperation()
	}
	return nil
}

// Effects describes product-owned operations rather than providing shell commands.
func (plan Plan) Effects() ([]string, error) {
	if err := plan.Validate(); err != nil {
		return nil, err
	}
	if plan.Action == Remove {
		return []string{"Disable mandatory ImageGuard runtime enforcement and verify the runtime transition", "Stop ImageGuard only after the runtime transition succeeds; retain accepted policy and durable identity"}, nil
	}
	effects := []string{"Verify the signed OCI CLI artifact and reviewed executable identity before host mutation", "Transfer the canonical installer through authenticated Rig transport", "Invoke the canonical installer and collect current installation and running evidence"}
	switch plan.Product {
	case ImageGuard:
		effects = append(effects, "Preserve mandatory enforcement, accepted policy, trust and durable identity")
	case Fabrik:
		effects = append(effects, "Require the existing journal, global grant and fencing; refuse activation when safe coordination is unavailable")
	case MediaStorage:
		effects = append(effects, "Preserve storage identities, durable state, disks and mounts")
	}
	return effects, nil
}

// OperationID follows the existing product receipt contract so ordinary
// reconciliation accepts explicit recovery of the same installer image.
func (plan Plan) OperationID() (string, error) {
	if err := plan.Validate(); err != nil {
		return "", err
	}
	var data []byte
	switch plan.Product {
	case ImageGuard:
		data = []byte(plan.Artifact.TargetReference + "\x00" + plan.NodeUID + "\x00" + strings.TrimPrefix(plan.Artifact.Platform, "linux/") + "\x00" + plan.Artifact.ExpectedSHA256)
	case MediaStorage:
		target := struct {
			Product          string `json:"product"`
			ClusterID        string `json:"clusterID"`
			NodeUID          string `json:"nodeUID"`
			ArtifactDigest   string `json:"artifactDigest"`
			Platform         string `json:"platform"`
			ExecutableSHA256 string `json:"executableSHA256"`
		}{string(plan.Product), plan.ClusterID, plan.NodeUID, strings.Split(plan.Artifact.TargetReference, "@")[1], plan.Artifact.Platform, plan.Artifact.ExpectedSHA256}
		data, _ = json.Marshal(struct {
			Target any
			Boot   string
		}{target, plan.BootID})
	default:
		return "", errors.New("Fabrik operation identity must come from its coordinated lifecycle journal")
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}
