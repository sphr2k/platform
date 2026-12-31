package forge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/cel-go/cel"
	"github.com/sphr2k/forge/internal/forge/domain"
	"go.yaml.in/yaml/v4"
)

const (
	httpsScheme = "https"
	githubUsage = "sts"
	pushAction  = "push"
	pullAction  = "pull"
)

type IssuerConfig struct {
	ID        string   `yaml:"id"`
	Issuer    string   `yaml:"issuer"`
	JWKSURI   string   `yaml:"jwksUri,omitempty"`
	Audiences []string `yaml:"audiences"`
	// Usages lists the credential types this issuer's identities may hold grants for: oci, sts (GitHub),
	// cloudflare-r2, cloudflare-api, doppler or github-actions. oci and github-actions stand alone.
	// Only GitHub Actions identities can hold oracle grants.
	Usages []string `yaml:"usages"`
	// People marks an issuer whose identities are people. Only they may hold wildcard and bucket-wide R2 grants
	// and use an ID token past its expiry together with the access token of the same login.
	People bool `yaml:"people,omitempty"`
}
type PrincipalConfig struct {
	Actions   *ActionsBinding `yaml:"actions,omitempty"`
	ID        string          `yaml:"id"`
	Issuer    string          `yaml:"issuer"`
	Condition string          `yaml:"condition"`
	// stack is set by expandStacks. Only a job that names this stack is the principal.
	stack string
}
type OCIGrant struct {
	Repositories []string `yaml:"repositories"`
	Actions      []string `yaml:"actions"`
}
type GrantConfig struct {
	// Oracle allows the exchange. What the token may do is decided by IAM policies in Oracle.
	Oracle     bool             `yaml:"oracle,omitempty"`
	Doppler    *DopplerGrant    `yaml:"doppler,omitempty"`
	Cloudflare *CloudflareGrant `yaml:"cloudflare,omitempty"`
	Principal  string           `yaml:"principal"`
	OCI        *OCIGrant        `yaml:"oci,omitempty"`
	GitHub     *domain.Grant    `yaml:"github,omitempty"`
}
type PolicyConfig struct {
	Oracle     *OracleConfig     `yaml:"oracle,omitempty"`
	Doppler    *DopplerConfig    `yaml:"doppler,omitempty"`
	Cloudflare *CloudflareConfig `yaml:"cloudflare,omitempty"`
	APIVersion string            `yaml:"apiVersion"`
	Issuers    []IssuerConfig    `yaml:"issuers"`
	Principals []PrincipalConfig `yaml:"principals"`
	Grants     []GrantConfig     `yaml:"grants"`
	// Stacks are shorthand for the principals and grants of OpenTofu stacks, see expandStacks.
	StackDefaults *StackDefaults         `yaml:"stackDefaults,omitempty"`
	Stacks        map[string]StackConfig `yaml:"stacks,omitempty"`
}
type VerifiedIdentity struct {
	Expires  time.Time
	Claims   map[string]any
	IssuerID string
	// Stack is what the job named in stackHeader. GitHub does not sign it.
	Stack string
}
type compiledPrincipal struct {
	cfg     PrincipalConfig
	program cel.Program
}
type verifiedIssuer struct {
	config   IssuerConfig
	verifier *oidc.IDTokenVerifier
	// session and access verify an ID token past its expiry together with the access token of the
	// same login. Only issuers with people: true have them.
	session *oidc.IDTokenVerifier
	access  *oidc.IDTokenVerifier
}

// pairSkew bounds how far apart the ID and access token of one login may have been issued.
const pairSkew = time.Minute

type Auth struct {
	oracle     *OracleConfig
	doppler    *DopplerConfig
	cloudflare *CloudflareConfig
	issuers    []verifiedIssuer
	principals []compiledPrincipal
	grants     []GrantConfig
}

func ParsePolicy(data []byte) (*Auth, []IssuerConfig, error) {
	var cfg PolicyConfig
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil {
		return nil, nil, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, nil, errors.New("multiple policy documents or trailing data")
	}
	if cfg.APIVersion != "forge/v1" {
		return nil, nil, errors.New("unsupported policy apiVersion")
	}
	if err := cfg.expandStacks(); err != nil {
		return nil, nil, err
	}
	if len(cfg.Issuers) == 0 || len(cfg.Principals) == 0 || len(cfg.Grants) == 0 {
		return nil, nil, errors.New("issuers, principals and grants required")
	}
	idmap, err := validateIssuers(cfg.Issuers)
	if err != nil {
		return nil, nil, err
	}
	env, err := cel.NewEnv(cel.Variable("claims", cel.MapType(cel.StringType, cel.DynType)))
	if err != nil {
		return nil, nil, err
	}
	if cfg.Cloudflare != nil {
		if err := cfg.Cloudflare.validate(); err != nil {
			return nil, nil, err
		}
	}
	if cfg.Doppler != nil {
		if err := cfg.Doppler.validate(); err != nil {
			return nil, nil, err
		}
	}
	if cfg.Oracle != nil {
		if err := cfg.Oracle.validate(); err != nil {
			return nil, nil, err
		}
	}
	a := &Auth{cloudflare: cfg.Cloudflare, doppler: cfg.Doppler, oracle: cfg.Oracle}
	principals := map[string]PrincipalConfig{}
	for _, p := range cfg.Principals {
		if p.ID == "" || p.Condition == "" || p.Issuer == "" {
			return nil, nil, errors.New("incomplete principal")
		}
		if _, exists := principals[p.ID]; exists {
			return nil, nil, fmt.Errorf("duplicate principal %q", p.ID)
		}
		if _, ok := idmap[p.Issuer]; !ok {
			return nil, nil, fmt.Errorf("principal %q has unknown issuer", p.ID)
		}
		if err := p.Actions.validate(idmap[p.Issuer]); err != nil {
			return nil, nil, err
		}
		ast, problems := env.Compile(p.Condition)
		if problems != nil && problems.Err() != nil {
			return nil, nil, fmt.Errorf("principal %q: %w", p.ID, problems.Err())
		}
		if ast.OutputType() != cel.BoolType {
			return nil, nil, fmt.Errorf("principal %q condition must return bool", p.ID)
		}
		program, err := env.Program(ast)
		if err != nil {
			return nil, nil, err
		}
		a.principals = append(a.principals, compiledPrincipal{cfg: p, program: program})
		principals[p.ID] = p
	}
	for _, g := range cfg.Grants {
		principal := principals[g.Principal]
		issuer := idmap[principal.Issuer]
		if b := principal.Actions; b != nil && b.Event == pullRequestEvent && !g.readOnly() {
			return nil, nil, errors.New("pull_request grants must be read-only")
		}
		switch {
		case g.Oracle:
			err = g.validateOracle(issuer, cfg.Oracle)
		case g.Doppler != nil:
			err = g.validateDoppler(issuer, cfg.Doppler)
		default:
			err = g.validateDomain(issuer, cfg.Cloudflare)
		}
		if err != nil {
			return nil, nil, err
		}
		if err := g.validateLegacyGrant(); err != nil {
			return nil, nil, err
		}
		a.grants = append(a.grants, g)
	}
	return a, cfg.Issuers, nil
}
func ValidatePolicyFile(file string) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	_, _, err = ParsePolicy(data)
	return err
}
func NewAuth(ctx context.Context, file string) (*Auth, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	a, issuers, err := ParsePolicy(data)
	if err != nil {
		return nil, err
	}
	for _, c := range issuers {
		if c.JWKSURI != "" {
			// Kubernetes' JWT issuer is cluster-internal, while the read-only
			// JWKS is exposed at a separate public HTTPS URL.
			a.issuers = append(a.issuers, c.verified(keySetVerifier(c.Issuer, oidc.NewRemoteKeySet(ctx, c.JWKSURI)))...)
			continue
		}
		tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		provider, err := oidc.NewProvider(tctx, c.Issuer)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("OIDC discovery %s: %w", c.ID, err)
		}
		a.issuers = append(a.issuers, c.verified(provider.Verifier)...)
	}
	return a, nil
}

type newVerifier func(*oidc.Config) *oidc.IDTokenVerifier

func keySetVerifier(issuer string, keys oidc.KeySet) newVerifier {
	return func(cfg *oidc.Config) *oidc.IDTokenVerifier { return oidc.NewVerifier(issuer, keys, cfg) }
}

// verified builds the verifiers of an issuer, one entry per audience.
func (c IssuerConfig) verified(verifier newVerifier) []verifiedIssuer {
	var result []verifiedIssuer
	for _, aud := range c.Audiences {
		vi := verifiedIssuer{config: c.forAudience(aud), verifier: verifier(&oidc.Config{ClientID: aud})}
		if c.People {
			vi.session = verifier(&oidc.Config{ClientID: aud, SkipExpiryCheck: true})
			vi.access = verifier(&oidc.Config{SkipClientIDCheck: true})
		}
		result = append(result, vi)
	}
	return result
}

func (a *Auth) VerifyFor(ctx context.Context, raw, usage string) (*VerifiedIdentity, error) {
	if strings.Count(raw, ".") != 2 {
		return nil, errors.New("invalid OIDC JWT")
	}
	for _, i := range a.issuers {
		if !i.config.allows(usage) {
			continue
		}
		verified, err := i.verifier.Verify(ctx, raw)
		if err != nil {
			continue
		}
		if i.config.Issuer == actionsIssuer && len(verified.Audience) != 1 {
			continue
		}
		claims := map[string]any{}
		if err := verified.Claims(&claims); err != nil {
			return nil, errors.New("invalid claims")
		}
		return &VerifiedIdentity{Expires: verified.Expiry, IssuerID: i.config.ID, Claims: claims}, nil
	}
	return nil, errors.New("OIDC JWT not valid for requested domain")
}

// VerifyPair verifies a bearer ID token, and with an access token of the same login it accepts the
// ID token past its expiry. Both tokens must come from the same issuer and subject, the access token's
// client_id must be the ID token's audience, and both must have been issued within pairSkew. The
// claims come from the ID token; the identity expires with the access token. Without an access token
// this is VerifyFor.
func (a *Auth) VerifyPair(ctx context.Context, idRaw, accessRaw, usage string) (*VerifiedIdentity, error) {
	if accessRaw == "" {
		return a.VerifyFor(ctx, idRaw, usage)
	}
	if strings.Count(idRaw, ".") != 2 || strings.Count(accessRaw, ".") != 2 {
		return nil, errors.New("invalid OIDC JWT")
	}
	for _, i := range a.issuers {
		if i.session == nil || i.access == nil || !i.config.allows(usage) {
			continue
		}
		id, err := i.session.Verify(ctx, idRaw)
		if err != nil {
			continue
		}
		access, err := i.access.Verify(ctx, accessRaw)
		if err != nil {
			continue
		}
		var bound struct {
			ClientID string `json:"client_id"`
		}
		skew := access.IssuedAt.Sub(id.IssuedAt)
		if access.Claims(&bound) != nil || bound.ClientID == "" || bound.ClientID != i.config.Audiences[0] ||
			id.Subject == "" || access.Subject != id.Subject || id.IssuedAt.IsZero() || access.IssuedAt.IsZero() ||
			skew < -pairSkew || skew > pairSkew {
			continue
		}
		claims := map[string]any{}
		if err := id.Claims(&claims); err != nil {
			return nil, errors.New("invalid claims")
		}
		return &VerifiedIdentity{Expires: access.Expiry, IssuerID: i.config.ID, Claims: claims}, nil
	}
	return nil, errors.New("OIDC JWT pair not valid for requested domain")
}
func (a *Auth) Verify(ctx context.Context, raw string) (*VerifiedIdentity, error) {
	return a.VerifyFor(ctx, raw, "oci")
}
func (a *Auth) matched(ctx context.Context, ident *VerifiedIdentity) map[string]bool {
	result := map[string]bool{}
	if ident == nil {
		return result
	}
	for _, p := range a.principals {
		if p.cfg.Issuer != ident.IssuerID || p.cfg.stack != ident.Stack || !p.cfg.Actions.matches(ident.Claims) {
			continue
		}
		out, _, err := p.program.ContextEval(ctx, map[string]any{"claims": ident.Claims})
		if err == nil && out.Value() == true {
			result[p.cfg.ID] = true
		}
	}
	return result
}
func (a *Auth) Allowed(ctx context.Context, ident *VerifiedIdentity, repo, action string) bool {
	matched := a.matched(ctx, ident)
	for _, g := range a.grants {
		if !matched[g.Principal] || g.OCI == nil {
			continue
		}
		if !contains(g.OCI.Actions, action) {
			continue
		}
		for _, p := range g.OCI.Repositories {
			ok, _ := path.Match(p, repo)
			if ok {
				return true
			}
		}
	}
	return false
}
func (a *Auth) AllowedGitHub(ctx context.Context, ident *VerifiedIdentity, req domain.TokenRequest) bool {
	matched := a.matched(ctx, ident)
	grants := []domain.Grant{}
	for _, g := range a.grants {
		if matched[g.Principal] && g.GitHub != nil {
			grants = append(grants, *g.GitHub)
		}
	}
	return domain.Covers(grants, req)
}
func (a *Auth) PrincipalIDs(ctx context.Context, ident *VerifiedIdentity) []string {
	matched := a.matched(ctx, ident)
	result := []string{}
	for k := range matched {
		result = append(result, k)
	}
	return result
}
func contains(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}

var repoRx = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]*$`)

type Operation struct {
	Repo, Action, MountFrom string
	Root                    bool
}

func ParseOperation(method, rawPath string) (Operation, error) {
	if method != "GET" && method != "HEAD" && method != "POST" && method != "PATCH" && method != "PUT" {
		return Operation{}, errors.New("method denied")
	}
	parts := strings.SplitN(rawPath, "?", 2)
	p := parts[0]
	if p == "/v2/" && (method == "GET" || method == "HEAD") {
		return Operation{Root: true}, nil
	}
	if !strings.HasPrefix(p, "/v2/") || strings.Contains(p, "%") {
		return Operation{}, errors.New("invalid path")
	}
	p = strings.TrimPrefix(p, "/v2/")
	var repo string
	switch {
	case strings.HasSuffix(p, "/tags/list") && (method == "GET" || method == "HEAD"):
		repo = strings.TrimSuffix(p, "/tags/list")
	case strings.Contains(p, "/manifests/"):
		repo = p[:strings.LastIndex(p, "/manifests/")]
	case strings.Contains(p, "/referrers/") && (method == "GET" || method == "HEAD"):
		repo = p[:strings.LastIndex(p, "/referrers/")]
	case strings.Contains(p, "/blobs/uploads/"):
		repo = p[:strings.LastIndex(p, "/blobs/uploads/")]
	case strings.Contains(p, "/blobs/"):
		repo = p[:strings.LastIndex(p, "/blobs/")]
	default:
		return Operation{}, errors.New("unsupported OCI endpoint")
	}
	if !repoRx.MatchString(repo) || strings.Contains(repo, "..") || strings.Contains(repo, "//") || strings.HasSuffix(repo, "/") {
		return Operation{}, errors.New("invalid repository name")
	}
	action := pullAction
	if method == "POST" || method == "PUT" || method == "PATCH" || strings.Contains(p, "/blobs/uploads/") {
		action = pushAction
	}
	op := Operation{Repo: repo, Action: action}
	if method == "POST" && strings.HasSuffix(p, "/blobs/uploads/") && len(parts) == 2 {
		q, err := url.ParseQuery(parts[1])
		if err != nil {
			return Operation{}, err
		}
		from := q.Get("from")
		if from != "" {
			if !repoRx.MatchString(from) || strings.Contains(from, "..") || strings.Contains(from, "//") {
				return Operation{}, errors.New("invalid mount source")
			}
			op.MountFrom = from
		}
	}
	return op, nil
}

// HasSTS reports whether the validated policy enables the GitHub STS audience.
func (a *Auth) HasSTS() bool {
	for _, i := range a.issuers {
		if i.config.allows(githubUsage) {
			return true
		}
	}
	return false
}

// HasOCI reports whether the policy grants registry access, which turns on the registry proxy.
func (a *Auth) HasOCI() bool {
	return slices.ContainsFunc(a.grants, func(g GrantConfig) bool { return g.OCI != nil })
}

func validateIssuers(issuers []IssuerConfig) (map[string]IssuerConfig, error) {
	idmap := map[string]IssuerConfig{}
	audienceUsage := map[string]string{}
	for _, c := range issuers {
		if (c.Issuer == actionsIssuer) != c.actions() || (c.actions() && c.JWKSURI != "") {
			return nil, errors.New("GitHub Actions requires dedicated usage and issuer discovery")
		}
		if c.People && (c.actions() || c.JWKSURI != "") {
			return nil, errors.New("people: true excludes GitHub Actions and jwksUri")
		}
		if c.ID == "" || c.Issuer == "" || len(c.Audiences) == 0 || !c.validUsage() {
			return nil, errors.New("invalid issuer configuration")
		}
		if c.JWKSURI != "" {
			jwksURL, err := url.Parse(c.JWKSURI)
			if err != nil || jwksURL.Scheme != httpsScheme || jwksURL.Hostname() == "" || jwksURL.User != nil || jwksURL.Fragment != "" || jwksURL.RawQuery != "" {
				return nil, fmt.Errorf("issuer %q has invalid HTTPS jwksUri", c.ID)
			}
		}
		if _, ok := idmap[c.ID]; ok {
			return nil, fmt.Errorf("duplicate issuer %q", c.ID)
		}
		audienceSeen := map[string]bool{}
		for _, aud := range c.Audiences {
			if (c.actions() && actionsDomains[aud] == "") || aud == "" || audienceSeen[aud] {
				return nil, errors.New("missing or duplicate audience")
			}
			key := c.Issuer + ":" + aud
			declared := strings.Join(c.Usages, ",")
			if usage, ok := audienceUsage[key]; ok && usage != declared {
				return nil, errors.New("OCI and STS must have distinct issuer/audience pairs")
			}
			audienceUsage[key] = declared
			audienceSeen[aud] = true
		}
		idmap[c.ID] = c
	}
	return idmap, nil
}

func (g GrantConfig) validateLegacyGrant() error {
	if g.OCI != nil {
		if len(g.OCI.Repositories) == 0 || len(g.OCI.Actions) == 0 {
			return errors.New("empty OCI grant")
		}
		for _, p := range g.OCI.Repositories {
			if p == "" {
				return errors.New("empty OCI pattern")
			}
			if _, err := path.Match(p, "sphr2k/test"); err != nil {
				return err
			}
		}
		for _, action := range g.OCI.Actions {
			if action != pullAction && action != pushAction {
				return errors.New("unknown OCI action")
			}
		}
	}
	if g.GitHub != nil {
		if err := domain.ValidateScope(g.GitHub.Scope, true); err != nil {
			return fmt.Errorf("grant: %w", err)
		}
		if len(g.GitHub.Permissions.Repository)+len(g.GitHub.Permissions.Organization) == 0 {
			return errors.New("empty GitHub grant permissions")
		}
		if err := domain.ValidatePermissions(g.GitHub.Permissions); err != nil {
			return err
		}
	}
	return nil
}
