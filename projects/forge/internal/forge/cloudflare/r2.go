package cloudflare

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
)

type R2Grant struct {
	Bucket  string   `json:"bucket"`
	Prefix  string   `json:"prefix"`
	Actions []string `json:"actions"`
}

// R2Policy is the policy form of an R2 grant: the same prefix and actions on each exactly named bucket.
type R2Policy struct {
	Buckets []string `yaml:"buckets"`
	Prefix  string   `yaml:"prefix"`
	Actions []string `yaml:"actions"`
}

// Grants expands the policy entry into one grant per bucket.
func (p R2Policy) Grants() []R2Grant {
	grants := make([]R2Grant, len(p.Buckets))
	for i, bucket := range p.Buckets {
		grants[i] = R2Grant{bucket, p.Prefix, p.Actions}
	}
	return grants
}

// R2AnyBucket names every bucket of the account. It must be the only bucket of its grant, and only an
// identity issuer for people may hold it.
const R2AnyBucket = "*"

// AnyKey reports whether the policy entry covers every key of its buckets.
func (p R2Policy) AnyKey() bool {
	return p.Prefix == ""
}

// AnyBucket reports whether the policy entry names every bucket.
func (p R2Policy) AnyBucket() bool {
	return len(p.Buckets) == 1 && p.Buckets[0] == R2AnyBucket
}

func (p R2Policy) Validate() error {
	if slices.Contains(p.Buckets, R2AnyBucket) {
		if len(p.Buckets) != 1 {
			return errors.New("the R2 wildcard must be the only bucket")
		}
		return R2Grant{Prefix: p.Prefix, Actions: p.Actions}.validateScope()
	}
	for i, g := range p.Grants() {
		if err := g.Validate(); err != nil {
			return err
		}
		if slices.Contains(p.Buckets[:i], g.Bucket) {
			return errors.New("duplicate R2 bucket")
		}
	}
	if len(p.Buckets) == 0 {
		return errors.New("missing R2 buckets")
	}
	return nil
}

// ValidateState requires one bucket: a state directory is reserved for one stack.
func (p R2Policy) ValidateState() error {
	if len(p.Buckets) != 1 {
		return errors.New("an R2 state grant names one bucket")
	}
	return p.Grants()[0].ValidateState()
}

const (
	// R2DefaultTTL is the lifetime of an R2 session when the request does not set one.
	R2DefaultTTL = 5 * time.Minute
	// R2DefaultMaxTTL is the longest ordinary R2 session unless the runtime config sets another ceiling.
	R2DefaultMaxTTL = 24 * time.Hour
	// R2StateMaxTTL bounds the opt-in lifetime of a state grant.
	R2StateMaxTTL = time.Hour
	// R2Limit is Cloudflare's ceiling for temporary R2 credentials (seven days).
	R2Limit = 7 * 24 * time.Hour
)

var (
	r2Bucket  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	r2Segment = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	r2Account = regexp.MustCompile(`^[a-f0-9]{32}$`)
)

func (g R2Grant) Validate() error {
	if !r2Bucket.MatchString(g.Bucket) {
		return errors.New("invalid R2 bucket")
	}
	return g.validateScope()
}

// validateScope checks the directory prefix and actions, which every grant shares.
// An empty prefix means every key of the bucket.
func (g R2Grant) validateScope() error {
	// R2 matches byte prefixes. Require a directory boundary so that a grant
	// for one tenant cannot also match a sibling with a longer name.
	if g.Prefix != "" {
		prefix, ok := strings.CutSuffix(g.Prefix, "/")
		if !ok || len(g.Prefix) > 1024 {
			return errors.New("invalid R2 directory prefix")
		}
		for part := range strings.SplitSeq(prefix, "/") {
			if part == "." || part == ".." || !r2Segment.MatchString(part) {
				return errors.New("invalid R2 prefix segment")
			}
		}
	}
	if len(g.Actions) == 0 {
		return errors.New("missing R2 actions")
	}
	// https://developers.cloudflare.com/r2/api/s3/temporary-credentials/
	for i, action := range g.Actions {
		switch action {
		case "HeadObject", "GetObject", "GetBucketLocation", "ListObjectsV1", "ListObjectsV2", "ListMultipartUploads", "ListParts",
			"PutObject", "DeleteObject", "DeleteObjects", "CopyObject",
			"CreateMultipartUpload", "UploadPart", "UploadPartCopy", "AbortMultipartUpload", "CompleteMultipartUpload":
		default:
			return errors.New("invalid R2 action")
		}
		if slices.Contains(g.Actions[:i], action) {
			return errors.New("duplicate R2 action")
		}
	}
	return nil
}

// ValidateState restricts extended sessions to the object operations used for
// state and its S3 lock file. Each operation has one prefix-scoped object key.
func (g R2Grant) ValidateState() error {
	if err := g.Validate(); err != nil {
		return err
	}
	if g.Prefix == "" {
		return errors.New("an R2 state grant needs a prefix")
	}
	for _, action := range g.Actions {
		switch action {
		case "HeadObject", "GetObject", "PutObject", "DeleteObject":
		default:
			return errors.New("invalid R2 state action")
		}
	}
	return nil
}

// CoversR2 combines actions only from grants covering the entire requested path.
func CoversR2(grants []R2Grant, requested R2Grant) bool {
	if requested.Validate() != nil {
		return false
	}
	missing := make(map[string]bool, len(requested.Actions))
	for _, action := range requested.Actions {
		missing[action] = true
	}
	for _, g := range grants {
		if requested.Bucket != g.Bucket && g.Bucket != R2AnyBucket || !strings.HasPrefix(requested.Prefix, g.Prefix) || g.validateScope() != nil {
			continue
		}
		for _, action := range g.Actions {
			delete(missing, action)
		}
		if len(missing) == 0 {
			return true
		}
	}
	return false
}

// CoveredR2Actions returns every action the grants allow on the whole requested path.
func CoveredR2Actions(grants []R2Grant, bucket, prefix string) []string {
	var actions []string
	for _, g := range grants {
		for _, action := range g.Actions {
			if !slices.Contains(actions, action) && CoversR2(grants, R2Grant{bucket, prefix, []string{action}}) {
				actions = append(actions, action)
			}
		}
	}
	return actions
}

type R2 struct {
	accountID, accessKeyID, secretAccessKey string
	now                                     func() time.Time
}

func NewR2(accountID, accessKeyID, secretAccessKey string) (*R2, error) {
	if !r2Account.MatchString(accountID) || accessKeyID == "" || secretAccessKey == "" || strings.ContainsAny(accessKeyID+secretAccessKey, " \r\n\t") {
		return nil, errors.New("invalid R2 parent credentials")
	}
	return &R2{accountID: accountID, accessKeyID: accessKeyID, secretAccessKey: secretAccessKey, now: time.Now}, nil
}

// R2Credentials is one temporary session. All three values authenticate a request.
type R2Credentials struct {
	AccessKeyID     string    `json:"access_key_id"`
	SecretAccessKey string    `json:"secret_access_key"`
	SessionToken    string    `json:"session_token"`
	ExpiresAt       time.Time `json:"expires_at"`
}

// Issue signs an already authorized request for the global R2 endpoint.
// https://developers.cloudflare.com/r2/examples/authenticate-r2-temp-credentials/
func (r *R2) Issue(requested R2Grant, ttl time.Duration) (any, error) {
	if ttl > R2Limit {
		return nil, errors.New("invalid R2 lifetime")
	}
	return r.issue(requested, ttl)
}

// IssueState requires prior authorization for the request's exact bucket,
// prefix, actions and lifetime under a single state grant.
func (r *R2) IssueState(requested R2Grant, ttl time.Duration) (any, error) {
	if ttl <= R2DefaultTTL || ttl > R2StateMaxTTL {
		return nil, errors.New("invalid R2 state lifetime")
	}
	if err := requested.ValidateState(); err != nil {
		return nil, err
	}
	return r.issue(requested, ttl)
}

func (r *R2) issue(requested R2Grant, ttl time.Duration) (any, error) {
	if r == nil || r.now == nil {
		return nil, errors.New("R2 issuer unavailable")
	}
	if err := requested.Validate(); err != nil {
		return nil, err
	}
	if ttl < time.Second || ttl%time.Second != 0 {
		return nil, errors.New("invalid R2 lifetime")
	}
	now := r.now().UTC().Truncate(time.Second)
	expires := now.Add(ttl)
	payload := map[string]any{
		"sub": r.accountID, "iss": r.accessKeyID, "aud": r.accountID + ".r2.cloudflarestorage.com",
		"iat": now.Unix(), "exp": expires.Unix(),
		"bucket": requested.Bucket, "actions": requested.Actions,
	}
	// Without paths the session covers the whole bucket, as Cloudflare documents for omitted prefixes.
	if requested.Prefix != "" {
		payload["paths"] = map[string][]string{"prefixPaths": {requested.Prefix}, "objectPaths": {}}
	}
	claims, err := json.Marshal(payload)
	if err != nil {
		return nil, errors.New("cannot encode R2 claims")
	}
	encode := base64.RawURLEncoding.EncodeToString
	input := encode([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + encode(claims)
	mac := hmac.New(sha256.New, []byte(r.secretAccessKey))
	mac.Write([]byte(input))
	signed := input + "." + encode(mac.Sum(nil))
	digest := sha256.Sum256([]byte(signed))
	return R2Credentials{
		AccessKeyID:     r.accessKeyID,
		SecretAccessKey: hex.EncodeToString(digest[:]),
		SessionToken:    base64.StdEncoding.EncodeToString([]byte("jwt/" + signed)),
		ExpiresAt:       expires,
	}, nil
}
