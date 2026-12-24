package imageguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Spec is one complete policy as its author writes it. The JSON names and the
// field order of Template are part of the policy digest.
type Spec struct {
	// Mode is audit or enforce.
	Mode      string              `json:"mode"`
	Templates map[string]Template `json:"templates"`
	Signers   map[string]Signer   `json:"signers"`
	// Unsigned lists repositories, or images with a sha256 digest, that start
	// without a signature.
	Unsigned []string `json:"unsigned,omitempty"`
}

// Template states which proofs a signature needs.
type Template struct {
	SourceRepository string `json:"sourceRepository,omitempty"`
	SourceRef        string `json:"sourceRef,omitempty"`
	PredicateType    string `json:"predicateType,omitempty"`
	// Either Issuer or PublicKeyURL is set.
	Issuer       string `json:"issuer,omitempty"`
	PublicKeyURL string `json:"publicKeyURL,omitempty"`
	SPKISHA256   string `json:"spkiSHA256,omitempty"`
	TrustRoot    string `json:"trustRoot,omitempty"`
	// TransparencyLog and CertificateTransparency are required or disabled.
	TransparencyLog         string `json:"transparencyLog"`
	CertificateTransparency string `json:"certificateTransparency"`
}

// Signer binds images to one identity under a template.
type Signer struct {
	Extends    string   `json:"extends"`
	Repository string   `json:"repository,omitempty"`
	Workflow   string   `json:"workflow,omitempty"`
	Ref        string   `json:"ref,omitempty"`
	Identity   string   `json:"identity,omitempty"`
	Images     []string `json:"images"`
}

const maxDocument = 1 << 20

// Decode reads exactly one JSON document and rejects unknown fields.
func Decode(r io.Reader, document any) error {
	dec := json.NewDecoder(io.LimitReader(r, maxDocument))
	dec.DisallowUnknownFields()
	if err := dec.Decode(document); err != nil {
		return fmt.Errorf("read policy: %w", err)
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("read policy: expected one JSON document")
	}
	return nil
}
