package forge

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/sphr2k/forge/internal/forge/oracle"
)

const (
	oracleUsage = "oracle"
	oraclePath  = "/v1/sts/oracle/token"
)

// OracleConfig names the identity domain and the OAuth client Forge authenticates with.
// The client secret comes from ORACLE_CLIENT_SECRET.
type OracleConfig struct {
	Domain   string `yaml:"domain"`
	ClientID string `yaml:"clientId"`
	// ResourceType is the impersonating resource of the domain's identity propagation trust.
	ResourceType string `yaml:"resourceType"`
}

func (c OracleConfig) validate() error {
	u, err := url.Parse(c.Domain)
	if err != nil || u.Scheme != httpsScheme || !strings.HasSuffix(u.Host, ".identity.oraclecloud.com") ||
		c.Domain != httpsScheme+"://"+u.Host || c.ClientID == "" || c.ResourceType == "" {
		return errors.New("invalid Oracle identity domain, client or resource type")
	}
	return nil
}

// oracleGrants allow the exchange. Oracle's own policies decide what the token may do.
type oracleGrants struct{}

func (oracleGrants) in(g GrantConfig) bool { return g.Oracle }

func (oracleGrants) validate(_ GrantConfig, issuer IssuerConfig, a *Auth) error {
	if a.oracle == nil || !issuer.actions() || !issuer.allows(oracleUsage) {
		return errors.New("an Oracle grant requires a configured Oracle domain and a GitHub Actions issuer")
	}
	return nil
}

// readOnly is true because Oracle grants by the signed event name, and a pull request gets read rights there.
func (oracleGrants) readOnly(GrantConfig) bool { return true }

func (oracleGrants) covers(_ *Auth, held []GrantConfig, _ any) bool { return len(held) > 0 }

// list has no request, because only the job has the key that belongs in it.
func (oracleGrants) list(_ *Auth, held []GrantConfig) []heldGrant {
	if len(held) == 0 {
		return nil
	}
	return []heldGrant{{Type: oracleUsage}}
}

type oracleIssuer interface {
	Exchange(ctx context.Context, subjectToken, publicKey string) (oracle.Credential, error)
}

// ConfigureOracle prepares the exchange when the policy has an oracle section.
func (h *STSHandler) ConfigureOracle() error {
	cfg := h.auth.oracle
	if cfg == nil {
		return nil
	}
	secret := os.Getenv("ORACLE_CLIENT_SECRET")
	if secret == "" {
		return errors.New("ORACLE_CLIENT_SECRET is required")
	}
	h.oracle = oracle.New(cfg.Domain, cfg.ClientID, secret, cfg.ResourceType)
	return nil
}

type oracleRequest struct {
	// SubjectToken is a second GitHub token of the same job. Its audience is the one Oracle trusts.
	SubjectToken string `json:"subject_token"`
	// PublicKey is the Base64 DER SubjectPublicKeyInfo of the job's temporary RSA key.
	PublicKey string `json:"public_key"`
}

func (r oracleRequest) valid() bool {
	der, err := base64.StdEncoding.DecodeString(r.PublicKey)
	if err != nil {
		return false
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	key, ok := parsed.(*rsa.PublicKey)
	return err == nil && ok && key.N.BitLen() >= 2048
}

// sameJob reports whether the token for Oracle describes the job that Forge authorized. Oracle's
// policies decide on the claims of that token, and Oracle verifies its signature.
func sameJob(authorized map[string]any, subjectToken string) bool {
	claims, err := oracle.Claims(subjectToken)
	if err != nil {
		return false
	}
	for _, name := range []string{"repository_id", "run_id", "run_attempt", "check_run_id", "event_name", "job_workflow_ref"} {
		if claims[name] != authorized[name] {
			return false
		}
	}
	return claims["run_id"] != nil
}

func (h *STSHandler) exchangeOracle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || h.oracle == nil {
		errorJSON(w, http.StatusNotFound, "invalid_request")
		return
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var ids []string
	var upstream error
	outcome := "delivery_failed"
	defer func() {
		h.log.Info("audit", "event", "forge.oracle.exchange", "request_id", requestID(), "principals", ids, "outcome", outcome, "upstream_error", upstream, "duration_ms", time.Since(started).Milliseconds())
	}()
	fail := func(status int, code string) {
		outcome = code
		errorJSON(w, status, code)
	}
	raw, ok := tokenFromHeader(r.Header)
	if !ok {
		fail(http.StatusUnauthorized, "invalid_identity")
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		fail(http.StatusBadRequest, "invalid_request")
		return
	}
	var req oracleRequest
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF || !req.valid() {
		fail(http.StatusBadRequest, "invalid_request")
		return
	}
	ident, err := h.auth.VerifyFor(ctx, raw, oracleUsage)
	if err != nil || !sameJob(ident.Claims, req.SubjectToken) {
		fail(http.StatusUnauthorized, "invalid_identity")
		return
	}
	ident.Stack = r.Header.Get(stackHeader)
	ids = h.auth.PrincipalIDs(ctx, ident)
	if !h.auth.covers(oracleGrants{}, ids, req) {
		fail(http.StatusForbidden, "permission_denied")
		return
	}
	select {
	case h.capacity <- struct{}{}:
		defer func() { <-h.capacity }()
	default:
		w.Header().Set("Retry-After", "1")
		fail(http.StatusTooManyRequests, "rate_limited")
		return
	}
	issued, err := h.oracle.Exchange(ctx, req.SubjectToken, req.PublicKey)
	if err != nil {
		upstream = err
		fail(http.StatusBadGateway, "oracle_upstream_error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if json.NewEncoder(w).Encode(issued) == nil {
		outcome = "allowed"
	}
}
