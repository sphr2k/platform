package cloudflare

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const (
	r2TestGet     = "GetObject"
	r2TestPut     = "PutObject"
	r2OtherBucket = "other"
	r2TestKeyID   = "parent-id"
	r2TestSecret  = "parent-secret"
	r2TestHead    = "HeadObject"
	r2JobPrefix   = "jobs/42/"
	r2JobsPrefix  = "jobs/"
	r2TestBucket  = "ci-data"
	r2TestAccount = "0123456789abcdef0123456789abcdef"
)

func TestCoversR2(t *testing.T) {
	grants := []R2Grant{
		{r2TestBucket, r2JobsPrefix, []string{r2TestGet, r2TestHead}},
		{r2TestBucket, r2JobPrefix, []string{r2TestPut}},
		{r2OtherBucket, r2JobsPrefix, []string{r2TestPut}},
	}
	for _, tc := range []struct {
		request R2Grant
		want    bool
	}{
		{R2Grant{r2TestBucket, r2JobsPrefix, []string{r2TestHead, r2TestGet}}, true},
		{R2Grant{r2TestBucket, r2JobPrefix, []string{r2TestGet}}, true},
		{R2Grant{r2TestBucket, r2JobPrefix, []string{r2TestPut}}, true},
		{R2Grant{r2TestBucket, r2JobPrefix, []string{r2TestGet, r2TestPut}}, true},
		{R2Grant{r2TestBucket, r2JobsPrefix, []string{r2TestGet, r2TestPut}}, false},
		{R2Grant{r2TestBucket, "jobs/43/", []string{r2TestGet, r2TestPut}}, false},
		{R2Grant{r2OtherBucket, r2JobPrefix, []string{r2TestGet, r2TestPut}}, false},
		{R2Grant{r2TestBucket, r2JobPrefix, []string{"ListObjectsV2"}}, false},
		{R2Grant{r2TestBucket, "jobs-old/", []string{r2TestGet}}, false},
		{R2Grant{r2OtherBucket, r2JobsPrefix, []string{r2TestGet}}, false},
	} {
		if CoversR2(grants, tc.request) != tc.want {
			t.Errorf("unexpected coverage for %+v", tc.request)
		}
	}
	for _, invalid := range [][]R2Grant{nil, {{r2TestBucket, "jobs", grants[0].Actions}}, {{r2TestBucket, r2JobsPrefix, []string{r2TestGet, r2TestHead, "*"}}}} {
		if CoversR2(invalid, grants[0]) {
			t.Fatal("missing or invalid grant authorized a request")
		}
	}
}

func TestR2InvalidScopes(t *testing.T) {
	r, err := NewR2(r2TestAccount, r2TestKeyID, r2TestSecret)
	if err != nil {
		t.Fatal(err)
	}
	valid := R2Grant{r2TestBucket, r2JobsPrefix, []string{r2TestGet}}
	reject := func(g R2Grant) {
		t.Helper()
		if g.Validate() == nil || CoversR2([]R2Grant{valid}, g) {
			t.Errorf("accepted invalid grant %+v", g)
		}
		if got, err := r.Issue(g, time.Minute); got != nil || err == nil {
			t.Error("issued invalid scope")
		}
	}
	for _, bucket := range []string{"", "ab", "CI-data", "ci-*", "-ci", "ci-", "ci.data", strings.Repeat("x", 64)} {
		reject(R2Grant{bucket, valid.Prefix, valid.Actions})
	}
	for _, prefix := range []string{"/", "jobs", "/jobs/", "jobs//", "jobs/../", "jobs/./", "jobs/*/", "jobs/?/", "jobs/[a]/", "jobs/%2e/", "jobs/\\/", "jobs/\n/", strings.Repeat("x", 1024) + "/"} {
		reject(R2Grant{valid.Bucket, prefix, valid.Actions})
	}
	for _, actions := range [][]string{nil, {}, {"*"}, {"Get*"}, {"object-read-only"}, {"getobject"}, {r2TestGet, r2TestGet}, {r2TestGet, "DeleteBucket"}} {
		reject(R2Grant{valid.Bucket, valid.Prefix, actions})
	}
	for _, ttl := range []time.Duration{-time.Second, 0, time.Millisecond, time.Second + 1} {
		if got, err := r.Issue(valid, ttl); got != nil || err == nil {
			t.Error("issued invalid lifetime")
		}
	}
}

func TestR2ParentValidation(t *testing.T) {
	for _, args := range [][3]string{{"", r2TestKeyID, r2TestSecret}, {r2TestAccount, "", r2TestSecret}, {r2TestAccount, r2TestKeyID, ""}, {r2TestAccount, r2TestKeyID, "parent-secret\n"}} {
		if r, err := NewR2(args[0], args[1], args[2]); r != nil || err == nil || strings.Contains(err.Error(), r2TestSecret) {
			t.Error("invalid parent accepted or disclosed")
		}
	}
}

func TestR2LocalSigning(t *testing.T) {
	r, err := NewR2(r2TestAccount, r2TestKeyID, r2TestSecret)
	if err != nil {
		t.Fatal(err)
	}
	r.now = func() time.Time { return time.Unix(1700000000, 123) }
	got, err := r.Issue(R2Grant{r2TestBucket, r2JobPrefix, []string{r2TestGet}}, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]string
	if err := json.Unmarshal(wire, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 4 || fields["access_key_id"] != r2TestKeyID || fields["expires_at"] != "2023-11-14T22:18:20Z" {
		t.Fatal("unexpected response shape or expiration")
	}

	// Independent Python hmac.digest and hashlib.sha256 vector over the
	// compact JWT with these exact claims, including no preset scope.
	const header = `{"alg":"HS256","typ":"JWT"}`
	const claims = `{"actions":["GetObject"],"aud":"0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com","bucket":"ci-data","exp":1700000300,"iat":1700000000,"iss":"parent-id","paths":{"objectPaths":[],"prefixPaths":["jobs/42/"]},"sub":"0123456789abcdef0123456789abcdef"}`
	const signature = "_OY88PKqNPxTpl-SitSxp26Tcz_rFC0WEBe303N1iDw"
	encode := base64.RawURLEncoding.EncodeToString
	jwt := encode([]byte(header)) + "." + encode([]byte(claims)) + "." + signature
	if fields["session_token"] != base64.StdEncoding.EncodeToString([]byte("jwt/"+jwt)) {
		t.Fatal("incorrect JWT claims, signature or session encoding")
	}
	if fields["secret_access_key"] != "a38fa42cb3522eb3444c0ce11d15ab8334e867f16ddd6add7d24a62b95062491" {
		t.Fatal("incorrect temporary secret derivation")
	}
}

// A grant or request without a prefix covers the whole bucket, and its session carries no paths.
func TestR2BucketWideSession(t *testing.T) {
	r, err := NewR2(r2TestAccount, r2TestKeyID, r2TestSecret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Issue(R2Grant{r2TestBucket, "", []string{r2TestGet}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(got.(r2Credentials).SessionToken)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(strings.TrimPrefix(string(raw), "jwt/"), ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "paths") || !strings.Contains(string(payload), `"bucket":"`+r2TestBucket+`"`) {
		t.Fatalf("bucket-wide claims: %s", payload)
	}
	whole := []R2Grant{{r2TestBucket, "", []string{r2TestGet}}}
	if !CoversR2(whole, R2Grant{r2TestBucket, "any/dir/", []string{r2TestGet}}) || !CoversR2(whole, R2Grant{r2TestBucket, "", []string{r2TestGet}}) {
		t.Fatal("bucket-wide grant does not cover the bucket")
	}
	if CoversR2([]R2Grant{{r2TestBucket, r2JobsPrefix, []string{r2TestGet}}}, R2Grant{r2TestBucket, "", []string{r2TestGet}}) {
		t.Fatal("prefix grant covered a bucket-wide request")
	}
	if (R2Grant{r2TestBucket, "", []string{r2TestGet}}).ValidateState() == nil {
		t.Fatal("state grant without prefix accepted")
	}
}
