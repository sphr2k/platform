package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:subresource:status
// +kubebuilder:validation:XValidation:rule="self.metadata.name == 'default'",message="only default is supported"
type NodeUpdatePolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              NodeUpdatePolicySpec   `json:"spec"`
	Status            NodeUpdatePolicyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type NodeUpdatePolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []NodeUpdatePolicy `json:"items"`
}

// +kubebuilder:validation:Pattern="^[0-9]+[.][0-9]+$"
type Minor string

// +kubebuilder:validation:Pattern="^([01][0-9]|2[0-3]):[0-5][0-9]$"
type ClockTime string

type MaintenanceWindow struct {
	Timezone     string    `json:"timezone"`
	ControlPlane ClockTime `json:"controlPlane"`
	Worker       ClockTime `json:"worker"`
}

type NodeUpdatePolicySpec struct {
	Enabled           bool              `json:"enabled"`
	Kairos            Minor             `json:"kairos"`
	Kubernetes        Minor             `json:"kubernetes"`
	MaintenanceWindow MaintenanceWindow `json:"maintenanceWindow"`
	// +kubebuilder:default=1
	// +kubebuilder:validation:Enum=1
	MaxUnavailable int32 `json:"maxUnavailable,omitempty"`
}

type NodeUpdatePolicyStatus struct {
	ObservedGeneration int64                      `json:"observedGeneration,omitempty"`
	TargetRelease      string                     `json:"targetRelease,omitempty"`
	Active             *UpdateGrant               `json:"active,omitempty"`
	Nodes              map[string]NodeObservation `json:"nodes,omitempty"`
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

type UpdateGrant struct {
	PolicyUID         string      `json:"policyUID"`
	NodeUID           string      `json:"nodeUID"`
	BootID            string      `json:"bootID"`
	CoordinatorBootID string      `json:"coordinatorBootID"`
	PreviousSlot      string      `json:"previousSlot"`
	Sequence          int64       `json:"sequence"`
	Digest            string      `json:"digest"`
	ExpiresAt         metav1.Time `json:"expiresAt"`
}

// NodeObservation has two writers. The operator pod on the node replaces the
// first group on each report. The coordinator owns the second group.
type NodeObservation struct {
	// +optional
	UID string `json:"uid"`
	// +optional
	BootID string `json:"bootID"`
	// +optional
	KairosVersion string `json:"kairosVersion"`
	// +optional
	K3sVersion string `json:"k3sVersion"`
	// AgentVersion should match OperatorVersion. It is empty while the agent is
	// unreachable or too old to report it.
	// +optional
	AgentVersion string `json:"agentVersion"`
	// +optional
	OperatorVersion string `json:"operatorVersion"`

	Release           string `json:"release,omitempty"`
	Digest            string `json:"digest,omitempty"`
	ConfirmedSequence int64  `json:"confirmedSequence,omitempty"`
	CordonOwned       bool   `json:"cordonOwned,omitempty"`
}
