package hostrecovery

import (
	"encoding/base64"
	"encoding/json"
	"errors"
)

// ValidateFabrikOperation binds public journal intent to the reviewed recovery
// plan. The canonical installer independently revalidates the live journal,
// desired fingerprint and global grant immediately before activation.
func (plan Plan) ValidateFabrikOperation() error {
	if len(plan.FabrikOperation) == 0 || len(plan.FabrikOperation) > 16<<10 {
		return errors.New("Fabrik recovery requires an existing coordinated lifecycle operation")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(plan.FabrikOperation)
	if err != nil {
		return err
	}
	var request struct {
		Operation struct {
			NodeName string `json:"nodeName"`
			NodeUID  string `json:"nodeUID"`
		} `json:"operation"`
		Desired struct {
			InstallerImage string `json:"installerImage"`
		} `json:"desired"`
		ClusterID string `json:"clusterID"`
	}
	if err = json.Unmarshal(raw, &request); err != nil {
		return err
	}
	if request.Operation.NodeName != plan.Node || request.Operation.NodeUID != plan.NodeUID || request.ClusterID != plan.ClusterID || request.Desired.InstallerImage != plan.Artifact.TargetReference {
		return errors.New("Fabrik journal operation differs from recovery target")
	}
	return nil
}
