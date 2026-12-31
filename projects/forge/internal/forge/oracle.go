package forge

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"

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

// LogValue keeps the token out of the audit event. The request says nothing else about the rights.
func (oracleRequest) LogValue() slog.Value { return slog.AnyValue(nil) }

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

func (h *STSHandler) oracleExchange() *exchange {
	if h.oracle == nil {
		return nil
	}
	return &exchange{
		endpoint: endpoint{event: "forge.oracle.exchange", usage: oracleUsage},
		grants:   oracleGrants{}, capacity: h.capacity,
		read: func(decode func(any) bool, c *caller) (any, issueFunc, *refusal) {
			var req oracleRequest
			if !decode(&req) || !req.valid() {
				return nil, nil, invalidRequest
			}
			if !sameJob(c.identity.Claims, req.SubjectToken) {
				return nil, nil, invalidIdentity
			}
			return req, func(ctx context.Context) (any, string, *refusal) {
				issued, err := h.oracle.Exchange(ctx, req.SubjectToken, req.PublicKey)
				if err != nil {
					return nil, "", &refusal{status: http.StatusBadGateway, code: "oracle_upstream_error", cause: err}
				}
				return issued, "", nil
			}, nil
		},
	}
}
