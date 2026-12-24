package v1alpha1

import (
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:subresource:status
// +kubebuilder:validation:XValidation:rule="self.metadata.name == 'default'",message="only default is supported"
type ImageGuardPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              ImageGuardPolicySpec   `json:"spec"`
	Status            ImageGuardPolicyStatus `json:"status,omitempty"`
}

type ImageGuardPolicyStatus struct {
	// Nodes holds one entry per node, written by the operator pod on that node.
	Nodes map[string]ImageGuardNode `json:"nodes,omitempty"`
}

// ImageGuardNode is the policy state of the agent. The node replaces every
// field on each report, so none of them uses omitempty.
type ImageGuardNode struct {
	// Generation and digest of the policy that the agent has cached.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration"`
	// +optional
	Digest string `json:"digest"`
	// +optional
	Mode string `json:"mode"`
	// Connected reports whether the agent is registered with containerd.
	// +optional
	Connected bool `json:"connected"`
	// LastFailure is the last failed image verification since boot.
	// +optional
	LastFailure string `json:"lastFailure"`
	// Problem explains why the agent or the policy is unavailable.
	// +optional
	Problem string `json:"problem"`
}

// +kubebuilder:object:root=true
type ImageGuardPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ImageGuardPolicy `json:"items"`
}

// +kubebuilder:validation:XValidation:rule="self.signers.all(k, self.signers[k].extends in self.templates)",message="unknown signer template"
type ImageGuardPolicySpec struct {
	// +kubebuilder:validation:Enum=audit;enforce
	Mode string `json:"mode"`
	// +kubebuilder:validation:MaxProperties=64
	Templates map[string]TrustTemplate `json:"templates"`
	// +kubebuilder:validation:MaxProperties=256
	Signers map[string]Signer `json:"signers"`
	// +kubebuilder:validation:items:Pattern="^[^@ *]+(@sha256:[a-f0-9]{64})?$"
	Unsigned []string `json:"unsigned,omitempty"`
}

// Policy converts the resource into the policy that ImageGuard compiles.
func (s ImageGuardPolicySpec) Policy() imageguard.Spec {
	spec := imageguard.Spec{
		Mode: s.Mode, Unsigned: s.Unsigned,
		Templates: make(map[string]imageguard.Template, len(s.Templates)),
		Signers:   make(map[string]imageguard.Signer, len(s.Signers)),
	}
	for name, t := range s.Templates {
		spec.Templates[name] = imageguard.Template(t)
	}
	for name, signer := range s.Signers {
		spec.Signers[name] = imageguard.Signer(signer)
	}
	return spec
}

// +kubebuilder:validation:XValidation:rule="has(self.publicKeyURL) != has(self.issuer)",message="choose one verification method"
// +kubebuilder:validation:XValidation:rule="!has(self.spkiSHA256) || has(self.publicKeyURL)",message="a key pin requires a URL"
type TrustTemplate struct {
	SourceRepository string `json:"sourceRepository,omitempty"`
	SourceRef        string `json:"sourceRef,omitempty"`
	// +kubebuilder:validation:Enum="https://sigstore.dev/cosign/sign/v1";"https://k8s.io/promo-tools/promotion/v1";"https://slsa.dev/provenance/v1"
	PredicateType string `json:"predicateType,omitempty"`
	// +kubebuilder:validation:Pattern="^https://.+"
	Issuer string `json:"issuer,omitempty"`
	// +kubebuilder:validation:Pattern="^https://.+"
	PublicKeyURL string `json:"publicKeyURL,omitempty"`
	// +kubebuilder:validation:Pattern="^[a-f0-9]{64}$"
	SPKISHA256 string `json:"spkiSHA256,omitempty"`
	TrustRoot  string `json:"trustRoot,omitempty"`
	// +kubebuilder:validation:Enum=required;disabled
	TransparencyLog string `json:"transparencyLog"`
	// +kubebuilder:validation:Enum=required;disabled
	CertificateTransparency string `json:"certificateTransparency"`
}

type Signer struct {
	// +kubebuilder:validation:MaxLength=128
	Extends    string `json:"extends"`
	Repository string `json:"repository,omitempty"`
	Workflow   string `json:"workflow,omitempty"`
	Ref        string `json:"ref,omitempty"`
	Identity   string `json:"identity,omitempty"`
	// +kubebuilder:validation:MinItems=1
	Images []string `json:"images"`
}
