package forge

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const (
	exchangeTimeout = 20 * time.Second
	maxRequestBody  = 64 << 10
)

// refusal is an answer without a credential. Its code is also the outcome in the audit event.
type refusal struct {
	status int
	code   string
	// retryAfter goes with status 429, one minute by default.
	retryAfter time.Duration
	// cause goes only into the audit event, so it must not contain credentials.
	cause error
}

var (
	invalidRequest   = &refusal{status: http.StatusBadRequest, code: "invalid_request"}
	invalidIdentity  = &refusal{status: http.StatusUnauthorized, code: "invalid_identity"}
	permissionDenied = &refusal{status: http.StatusForbidden, code: "permission_denied"}
	rateLimited      = &refusal{status: http.StatusTooManyRequests, code: "rate_limited"}
	allBusy          = &refusal{status: http.StatusTooManyRequests, code: "rate_limited", retryAfter: time.Second}
)

func (f *refusal) write(w http.ResponseWriter) {
	if f.status == http.StatusTooManyRequests {
		delay := cmp.Or(f.retryAfter, time.Minute)
		w.Header().Set("Retry-After", strconv.FormatInt(int64((delay-1)/time.Second)+1, 10))
	}
	errorJSON(w, f.status, f.code)
}

// caller is a verified identity and what the audit event says about its request.
type caller struct {
	identity   *VerifiedIdentity
	principals []string
	// requested is what a valid request asks for. The outcome says whether it was granted.
	requested any
	tokenID   string
	outcome   string
	cause     error
}

func (c *caller) audit(log *slog.Logger, e endpoint, started time.Time) {
	log.Info("audit", "event", e.event, "request_id", requestID(), "domain", e.usage, "principals", c.principals,
		"requested", fields(c.requested), "token_id", c.tokenID, "outcome", c.outcome, "upstream_error", c.cause,
		"duration_ms", time.Since(started).Milliseconds())
	measure(e.event, c.outcome, started)
}

// fields turns a request into plain maps, because OpenTelemetry knows no structs.
func fields(request any) any {
	data, err := json.Marshal(slog.AnyValue(request).Resolve().Any())
	var plain any
	if err != nil || json.Unmarshal(data, &plain) != nil {
		return nil
	}
	return plain
}

var operations, _ = otel.Meter("github.com/sphr2k/forge").Float64Histogram("forge.operation.duration",
	metric.WithUnit("s"), metric.WithDescription("Duration of the operations that write an audit event"),
	metric.WithExplicitBucketBoundaries(0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20))

// measure counts an operation. Its labels have few values, everything else is in the audit event.
func measure(event, outcome string, started time.Time) {
	operations.Record(context.Background(), time.Since(started).Seconds(),
		metric.WithAttributes(attribute.String("event", event), attribute.String("outcome", outcome)))
}

// endpoint is what the audit event and the identity check need to know about an address.
type endpoint struct {
	event, usage string
	// bare means that the Authorization header holds the identity without a scheme.
	bare bool
}

// serve verifies the identity, lets answer decide and writes the audit event. answer ends with the identity.
func (h *STSHandler) serve(w http.ResponseWriter, r *http.Request, e endpoint, answer func(context.Context, *caller) (any, *refusal)) {
	started := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()
	// The server also reads the body of a refused request, so the deadline comes before the identity. The server
	// lifts it for the next request.
	_ = http.NewResponseController(w).SetReadDeadline(started.Add(h.timeout))
	c := &caller{outcome: "delivery_failed"}
	defer func() { c.audit(h.log, e, started) }()
	var response any
	refused := h.identify(ctx, r, e, c)
	if refused == nil {
		ctx, expire := context.WithDeadline(ctx, c.identity.Expires)
		defer expire()
		response, refused = answer(ctx, c)
	}
	if refused != nil {
		c.outcome, c.cause = refused.code, refused.cause
		refused.write(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if json.NewEncoder(w).Encode(response) == nil {
		c.outcome = "allowed"
	}
}

func (h *STSHandler) identify(ctx context.Context, r *http.Request, e endpoint, c *caller) *refusal {
	header := r.Header
	if values := header.Values("Authorization"); e.bare && len(values) == 1 {
		header = http.Header{"Authorization": {"Bearer " + values[0]}}
	}
	raw, access, ok := credentialsFromHeader(header)
	if !ok {
		return invalidIdentity
	}
	identity, err := h.auth.VerifyPair(ctx, raw, access, e.usage)
	if err != nil {
		return invalidIdentity
	}
	identity.Stack = r.Header.Get(stackHeader)
	c.identity, c.principals = identity, h.auth.PrincipalIDs(ctx, identity)
	return nil
}

// issueFunc obtains the credential of an authorized request. tokenID names it at the provider, if it has a name.
type issueFunc func(context.Context) (credential any, tokenID string, refused *refusal)

// exchange is what a provider adds to the common sequence.
type exchange struct {
	endpoint
	// method is POST by default.
	method   string
	grants   grantType
	capacity chan struct{}
	// read checks the request and says how to issue its credential. decode reads the body into its argument
	// and reports whether it fits. The request goes to grants.covers and into the audit event.
	read func(decode func(any) bool, c *caller) (request any, issue issueFunc, refused *refusal)
}

// exchange runs every exchange in the same order: identity, body, grant, capacity, issue. Without x, the
// provider is not configured.
func (h *STSHandler) exchange(w http.ResponseWriter, r *http.Request, x *exchange) {
	if x == nil || r.Method != cmp.Or(x.method, http.MethodPost) {
		errorJSON(w, http.StatusNotFound, "invalid_request")
		return
	}
	h.serve(w, r, x.endpoint, func(ctx context.Context, c *caller) (any, *refusal) {
		request, issue, refused := x.read(func(target any) bool { return decodeBody(w, r, target) }, c)
		if refused != nil {
			return nil, refused
		}
		c.requested = request
		if !h.auth.covers(x.grants, c.principals, request) {
			return nil, permissionDenied
		}
		select {
		case x.capacity <- struct{}{}:
			defer func() { <-x.capacity }()
		default:
			return nil, allBusy
		}
		// The identity may have expired while the body arrived.
		if ctx.Err() != nil {
			return nil, invalidIdentity
		}
		credential, tokenID, refused := issue(ctx)
		c.tokenID = tokenID
		return credential, refused
	})
}

// decodeBody accepts exactly one JSON value without unknown fields.
func decodeBody(w http.ResponseWriter, r *http.Request, target any) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBody))
	d.DisallowUnknownFields()
	return d.Decode(target) == nil && d.Decode(new(any)) == io.EOF
}
