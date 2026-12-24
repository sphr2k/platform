package evidence

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry/remote/errcode"
)

// Reason is a stable class of failure. Test for one with errors.Is or read it
// with errors.As. The wrapped cause stays available for the details.
type Reason string

const (
	SignatureMissing    Reason = "signature missing"
	SignatureInvalid    Reason = "signature invalid"
	SignerMismatch      Reason = "signer mismatch"
	EvidenceInvalid     Reason = "evidence invalid"
	NotFound            Reason = "not found in registry"
	RegistryDenied      Reason = "registry access denied"
	RegistryUnavailable Reason = "registry unavailable"
	TrustUnavailable    Reason = "trust unavailable"
)

func (r Reason) Error() string { return string(r) }

func (r Reason) wrap(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", r, err)
}

func registryError(err error) error {
	if err == nil {
		return nil
	}
	status := 0
	if e, ok := errors.AsType[*errcode.ErrorResponse](err); ok {
		status = e.StatusCode
	}
	if e, ok := errors.AsType[*transport.Error](err); ok {
		status = e.StatusCode
	}
	_, network := errors.AsType[net.Error](err)
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return RegistryDenied.wrap(err)
	case status == http.StatusNotFound || errors.Is(err, errdef.ErrNotFound):
		return NotFound.wrap(err)
	case status != 0 || network || errors.Is(err, context.Canceled):
		return RegistryUnavailable.wrap(err)
	}
	return EvidenceInvalid.wrap(err)
}

func bundleError(err error) error {
	if _, ok := errors.AsType[*verify.ErrNoMatchingCertificateIdentity](err); ok {
		return SignerMismatch.wrap(err)
	}
	return SignatureInvalid.wrap(err)
}

func signatureTagError(err error) error {
	if _, ok := errors.AsType[*cosign.ErrNoSignaturesFound](err); ok {
		return SignatureMissing.wrap(err)
	}
	if _, ok := errors.AsType[*cosign.ErrImageTagNotFound](err); ok {
		return SignatureMissing.wrap(err)
	}
	if _, ok := errors.AsType[*cosign.ErrNoMatchingSignatures](err); ok {
		// cosign joins the causes of all signatures into one text.
		if strings.Contains(err.Error(), "none of the expected identities matched") || strings.Contains(err.Error(), "expected GitHub Workflow") {
			return SignerMismatch.wrap(err)
		}
		return SignatureInvalid.wrap(err)
	}
	return registryError(err)
}
