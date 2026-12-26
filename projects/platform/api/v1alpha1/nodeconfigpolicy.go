package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// NodeConfigPolicy puts small configuration files on the selected nodes. A
// reboot returns a node to its image, then the policy is applied again.
//
// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:subresource:status
type NodeConfigPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              NodeConfigPolicySpec   `json:"spec"`
	Status            NodeConfigPolicyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type NodeConfigPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []NodeConfigPolicy `json:"items"`
}

type NodeConfigPolicySpec struct {
	// NodeSelector lists the labels a node must have. Empty selects all nodes.
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`
	// Files on the host. If two policies contain the same path, the policy whose
	// name sorts first wins and the other one fails.
	// +listType=map
	// +listMapKey=path
	Files []NodeConfigFile `json:"files"`
}

type NodeConfigFile struct {
	// Path is absolute and below an allowed path of the agent.
	// +kubebuilder:validation:Pattern="^/"
	Path    string `json:"path"`
	Content string `json:"content"`
	// Restart names a systemd unit to restart when the file changes or goes away.
	Restart string `json:"restart,omitempty"`
}

type NodeConfigPolicyStatus struct {
	// Nodes holds one entry per selected node, written by the operator pod there.
	Nodes map[string]NodeConfigNode `json:"nodes,omitempty"`
}

// NodeConfigNode is replaced as a whole on each report, so no field uses omitempty.
type NodeConfigNode struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration"`
	// State is Applied or Failed.
	// +optional
	State string `json:"state"`
	// Path is the first file that failed.
	// +optional
	Path string `json:"path"`
	// +optional
	Message string `json:"message"`
}
