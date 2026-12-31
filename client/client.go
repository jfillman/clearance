package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jfillman/clearance/internal/tlsutil"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Defaults: the outage policy of 2026-11-02 (spec R-3).
const (
	DefaultTimeout          = 250 * time.Millisecond
	DefaultRetries          = 1
	DefaultBreakerThreshold = 5
	DefaultBreakerCooldown  = 5 * time.Second
	DefaultMaxResponseBytes = 4 << 20
)

// DefaultOnBehalfOfHeader names the person a delegate acts for on the gate's clear and deny: the core's default
// CLEARANCE_ON_BEHALF_OF_HEADER (Options.OnBehalfOfHeader for a core configured otherwise).
const DefaultOnBehalfOfHeader = "X-Clearance-On-Behalf-Of"

// Options configure a Client. The zero value of each field is its default.
type Options struct {
	// BaseURL is the core's URL (http://clearance-core.clearance-system:8080). A path prefix is kept.
	BaseURL string
	// Token gives the bearer token, asked for on every request. Nil sends none (only /healthz and /readyz work).
	Token TokenSource
	// Provider is the registered provider name RecordRequest.Provider defaults to.
	Provider string
	// ProviderVersion is this provider's release (X.Y.Z). With Provider set, every call carries it as
	// `Clearance-Provider: <Provider>/<ProviderVersion>`, and a core whose compatibility table does not accept it refuses the
	// call with 412 and code provider_version_unsupported (ErrProviderVersion). "" sends no header.
	ProviderVersion string
	// OnBehalfOfHeader is the header the core reads a delegate's person from; default DefaultOnBehalfOfHeader.
	OnBehalfOfHeader string
	// Timeout bounds each attempt (connect, send, the whole answer read). Default 250 ms.
	Timeout time.Duration
	// Retries is how many times a retryable failure is retried; default 1, negative is none.
	Retries int
	// RetryBackoff is the base wait before a retry: retry n waits a random time in [b/2, b] with b =
	// RetryBackoff*2^(n-1), at most RetryBackoffMax ("equal jitter", so callers that failed together do not retry
	// together). Zero, the default, retries at once (the gate's 250 ms outage policy). The caller's context bounds it.
	RetryBackoff time.Duration
	// RetryBackoffMax caps one wait; default 8 times RetryBackoff.
	RetryBackoffMax time.Duration
	// BreakerThreshold is how many consecutive unavailable calls open the breaker; default 5, negative is none.
	BreakerThreshold int
	// BreakerCooldown is how long an open breaker fails calls fast before one probe goes through; default 5 s.
	BreakerCooldown time.Duration
	// MaxResponseBytes caps an answer's body; default 4 MiB.
	MaxResponseBytes int64
	// StrictResponses restores strict response decoding: an answer with a field this client does not know is
	// ErrBadResponse. Off by default, so a client keeps working against a newer core that has added fields to its
	// answers. Either way a value of the wrong JSON type and data after the JSON value are
	// ErrBadResponse; tolerance covers unknown fields only.
	StrictResponses bool
	// AllowUnknownFields is ignored.
	//
	// Deprecated: unknown response fields are now tolerated by default; see StrictResponses. The field remains so
	// existing code that sets it still compiles.
	AllowUnknownFields bool
	// CAFile is a PEM file of extra root certificates (a private in-cluster CA) trusted besides the system roots, for
	// an https BaseURL. "": the system roots only. The server is always verified; there is no skip. Ignored when
	// HTTPClient is set (that client carries its own trust).
	CAFile string
	// HTTPClient is the transport. Default: a client of its own with keep-alives, no proxy from the environment
	// and no redirects (a bearer token never follows one).
	HTTPClient *http.Client
	// UserAgent is sent as User-Agent; default "clearance-go-client".
	UserAgent string
	// Clock is the breaker's clock (tests); default time.Now.
	Clock func() time.Time
}

// Client calls the Clearance core. It is safe for concurrent use; one Client (one breaker) per core.
type Client struct {
	base    string
	opt     Options
	http    *http.Client
	breaker *breaker
}

// New checks opt and returns a Client.
func New(opt Options) (*Client, error) {
	u, err := url.Parse(opt.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("clearance client: BaseURL %q is not an http(s) URL", opt.BaseURL)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("clearance client: BaseURL carries no credentials, query or fragment")
	}
	if opt.Timeout == 0 {
		opt.Timeout = DefaultTimeout
	}
	if opt.OnBehalfOfHeader == "" {
		opt.OnBehalfOfHeader = DefaultOnBehalfOfHeader
	}
	if opt.Timeout < 0 {
		return nil, errors.New("clearance client: Timeout is positive")
	}
	switch {
	case opt.Retries == 0:
		opt.Retries = DefaultRetries
	case opt.Retries < 0:
		opt.Retries = 0
	}
	switch {
	case opt.BreakerThreshold == 0:
		opt.BreakerThreshold = DefaultBreakerThreshold
	case opt.BreakerThreshold < 0:
		opt.BreakerThreshold = 0
	}
	if opt.RetryBackoff < 0 {
		return nil, errors.New("clearance client: RetryBackoff is not negative")
	}
	if opt.RetryBackoffMax <= 0 {
		opt.RetryBackoffMax = 8 * opt.RetryBackoff
	}
	if opt.BreakerCooldown <= 0 {
		opt.BreakerCooldown = DefaultBreakerCooldown
	}
	if opt.MaxResponseBytes <= 0 {
		opt.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if opt.UserAgent == "" {
		opt.UserAgent = "clearance-go-client"
	}
	if opt.Clock == nil {
		opt.Clock = time.Now
	}
	hc := opt.HTTPClient
	if hc == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil
		tr.MaxIdleConnsPerHost = 32
		tc, err := tlsutil.ClientConfig(opt.CAFile)
		if err != nil {
			return nil, fmt.Errorf("clearance client: CAFile: %w", err)
		}
		tr.TLSClientConfig = tc
		hc = &http.Client{Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return &Client{base: strings.TrimRight(u.String(), "/"), opt: opt, http: hc,
		breaker: &breaker{threshold: opt.BreakerThreshold, cooldown: opt.BreakerCooldown, now: opt.Clock}}, nil
}

// NewHTTPClient is a plain http.Client for callers that speak to Clearance without the Client (a feed reader): the system roots
// plus caFile, the environment's proxy settings (HTTP_PROXY, HTTPS_PROXY, NO_PROXY, as these readers always had), no redirects (a bearer
// token never follows one). caFile "": the system roots only.
func NewHTTPClient(caFile string, timeout time.Duration) (*http.Client, error) {
	tc, err := tlsutil.ClientConfig(caFile)
	if err != nil {
		return nil, fmt.Errorf("clearance client: CA file: %w", err)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone() // keeps ProxyFromEnvironment
	tr.TLSClientConfig = tc
	return &http.Client{Transport: tr, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// BreakerState is the breaker's state now.
func (c *Client) BreakerState() BreakerState { return c.breaker.state() }

// Evaluate asks for a decision. A deny is a result with Decision false, not an error. Errors: ErrCoreUnavailable
// (act on the outage policy), *APIError (the request is wrong), ErrBadResponse, ErrToken. Retried on a timeout
// too: deciding is a pure function, and a retried request at worst leaves one more decision record that no
// outcome names.
func (c *Client) Evaluate(ctx context.Context, req *EvaluationRequest) (*EvaluationResult, error) {
	var out EvaluationResult
	err := c.call(ctx, call{op: "evaluate", method: "POST", path: "/access/v1/evaluation", body: req,
		retry: retryAny}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// EvaluateForeign asks for a decision with a plain AuthZEN request, as a provider registered with profile foreign
// does (ForeignRequest). The answer is a 200 whether the core decided or refused (an unparsable request is a deny
// with Context.Reason, not an error); the errors and the retry rules are Evaluate's.
func (c *Client) EvaluateForeign(ctx context.Context, req *ForeignRequest) (*EvaluationResult, error) {
	var out EvaluationResult
	err := c.call(ctx, call{op: "evaluate", method: "POST", path: "/access/v1/evaluation", body: req,
		retry: retryAny}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// Outcome reports an allowed decision's result, once. Retried only when the request cannot have been acted on (a
// failed dial, a 503): a second outcome is refused (409), so a blind retry could turn a success into an error.
func (c *Client) Outcome(ctx context.Context, decisionID string, req *OutcomeRequest) (*RecordRef, error) {
	if decisionID == "" {
		return nil, errors.New("clearance client: no decision id (an unrecorded decision takes no outcome)")
	}
	var out RecordRef
	err := c.call(ctx, call{op: "recordOutcome", method: "POST",
		path: "/v1/decisions/" + url.PathEscape(decisionID) + "/outcome", body: req, retry: retryUnsent}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// Record appends the provider's own record (one of RecordKinds). req.Provider empty is Options.Provider. Retried only
// when the request cannot have been acted on, so a record is not written twice. A 429 (the sender is over the core's
// records rate) is waited out and sent again within Options.Retries; past them, or when the Retry-After would pass the
// context's deadline, it is an *APIError with Status 429 and RetryAfter (errors.Is(err, ErrRateLimited)): keep the
// record and send it again after that wait. A 503 with Retry-After (the core is busy and wrote nothing) is waited out
// the same way; past the retries it is an *UnavailableError with Status 503 and RetryAfter: keep the record and send it
// again after that wait.
func (c *Client) Record(ctx context.Context, req *RecordRequest) (*RecordRef, error) {
	body := *req
	if body.Provider == "" {
		body.Provider = c.opt.Provider
	}
	var out RecordRef
	if err := c.call(ctx, call{op: "appendRecord", method: "POST", path: "/v1/records", body: &body,
		retry: retryUnsent}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PublishDefinitions replaces the core's set of cluster-pinned agent definitions with the provider's (the
// provider is registered with definitions: true). req.Provider empty is Options.Provider. A publish of the same
// set changes and records nothing, so it is retried as an evaluation is.
func (c *Client) PublishDefinitions(ctx context.Context, req *DefinitionsRequest) (*DefinitionsResult, error) {
	body := *req
	if body.Provider == "" {
		body.Provider = c.opt.Provider
	}
	if body.Pins == nil {
		body.Pins = []PinnedDefinition{}
	}
	var out DefinitionsResult
	if err := c.call(ctx, call{op: "publishDefinitions", method: "PUT", path: "/v1/definitions", body: &body,
		retry: retryAny}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PublishTargets replaces the core's declared targets for source (the provider is registered with targets naming it).
// Publishing the same set again changes and records nothing, so it is retried as an evaluation is.
func (c *Client) PublishTargets(ctx context.Context, source string, req *TargetsRequest) (*TargetsResult, error) {
	body := *req
	if body.Targets == nil {
		body.Targets = []Target{}
	}
	for i := range body.Targets {
		if body.Targets[i].Gates == nil {
			body.Targets[i].Gates = []TargetGate{}
		}
		if body.Targets[i].Observers == nil {
			body.Targets[i].Observers = []TargetObserver{}
		}
	}
	var out TargetsResult
	if err := c.call(ctx, call{op: "publishTargets", method: "PUT", path: "/v1/targets/" + url.PathEscape(source), body: &body,
		retry: retryAny}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ReportProtection replaces the core's reported protected pairs for cluster (the provider's `protection` list pairs
// this caller with it). Reporting the same set again changes and records nothing, so it is retried as an evaluation is.
func (c *Client) ReportProtection(ctx context.Context, cluster string, req *ProtectionRequest) (*ProtectionResult, error) {
	body := *req
	if body.Pairs == nil {
		body.Pairs = []ProtectedPair{}
	}
	var out ProtectionResult
	if err := c.call(ctx, call{op: "reportProtection", method: "PUT", path: "/v1/protection/" + url.PathEscape(cluster), body: &body,
		retry: retryAny}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ReportGranted reports the change ids the cluster's active grants list (the whole set). Reporting the same set again
// changes nothing, so it is retried as an evaluation is.
func (c *Client) ReportGranted(ctx context.Context, cluster string, req *GrantReportRequest) (*GrantReportResult, error) {
	body := *req
	if body.Changes == nil {
		body.Changes = []string{}
	}
	var out GrantReportResult
	if err := c.call(ctx, call{op: "reportGranted", method: "PUT", path: "/v1/grant-reports/" + url.PathEscape(cluster), body: &body,
		retry: retryAny}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RegisterChange registers (or re-evaluates) a change; the caller is a verifier. Registering is idempotent, so it
// is retried as an evaluation is.
func (c *Client) RegisterChange(ctx context.Context, req *ChangeRequest) (*Change, error) {
	out, err := c.RegisterChangeWithToken(ctx, req)
	if err != nil {
		return nil, err
	}
	return &out.Change, nil
}

// RegisterChangeWithToken is RegisterChange, answering the change's live clearance token beside it when it is cleared.
// Verify the token before acting on it.
func (c *Client) RegisterChangeWithToken(ctx context.Context, req *ChangeRequest) (*RegisteredChange, error) {
	var out RegisteredChange
	if err := c.call(ctx, call{op: "registerChange", method: "POST", path: "/v1/clearances", body: req,
		retry: retryAny}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Clear approves a holding change as the caller, or as onBehalfOf when the caller is a delegate ("" = itself).
func (c *Client) Clear(ctx context.Context, changeID, onBehalfOf string) (*Decided, error) {
	var out Decided
	if err := c.call(ctx, call{op: "clearChange", method: "POST",
		path: "/v1/clearances/" + url.PathEscape(changeID) + "/clear", body: struct{}{}, onBehalfOf: onBehalfOf,
		retry: retryUnsent}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Deny denies a holding change with a reason.
func (c *Client) Deny(ctx context.Context, changeID, reason, onBehalfOf string) (*Decided, error) {
	var out Decided
	if err := c.call(ctx, call{op: "denyChange", method: "POST",
		path: "/v1/clearances/" + url.PathEscape(changeID) + "/deny", body: map[string]string{"reason": reason},
		onBehalfOf: onBehalfOf, retry: retryUnsent}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ChangeOutcome reports what the apply of a cleared terraform-plan change did, once; the caller is the principal
// that registered the change. The core records deploy.outcome with matched (the applied plan digest is the cleared
// one) and, on a mismatch, deploy.exception (digest-mismatch). A second outcome is refused (409, DG-STATE), so it is
// retried only when it was not sent.
func (c *Client) ChangeOutcome(ctx context.Context, changeID string, req *ChangeOutcomeRequest) (*ChangeOutcomeResult, error) {
	var out ChangeOutcomeResult
	if err := c.call(ctx, call{op: "recordChangeOutcome", method: "POST",
		path: "/v1/clearances/" + url.PathEscape(changeID) + "/outcome", body: req, retry: retryUnsent}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Provenance asks for a pull request's agent-identity and agent-scope verdicts; the caller is a verifier.
func (c *Client) Provenance(ctx context.Context, req *ProvenanceRequest) (*Verdict, error) {
	var out Verdict
	if err := c.call(ctx, call{op: "verifyProvenance", method: "POST", path: "/v1/provenance", body: req,
		retry: retryAny}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Clearance is a change's state and its live clearance token (Token nil when it has none). The caller is a
// registered provider or the verifier that registered the change. A read: retried as an evaluation is.
func (c *Client) Clearance(ctx context.Context, changeID string) (*ClearanceAnswer, error) {
	var out ClearanceAnswer
	if err := c.call(ctx, call{op: "getClearance", method: "GET", path: "/v1/clearances/" + url.PathEscape(changeID),
		retry: retryAny}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AppliedChanges lists the changes on a target (scope and environment) recorded applied with the outcome's time in
// [since, until), in outcome order, of the kind when one is given (GET /v1/clearances?applied=true, SDK-11,
// experimental). For a provider whose protection entries name the caller for the scope. A read: retried as an
// evaluation is. Complete false in the answer means the window holds more than one answer carries.
func (c *Client) AppliedChanges(ctx context.Context, scope, env, kind string, since, until time.Time) (*AppliedChanges, error) {
	q := url.Values{}
	q.Set("target", scope+"/"+env)
	q.Set("applied", "true")
	q.Set("since", since.UTC().Format(time.RFC3339))
	q.Set("until", until.UTC().Format(time.RFC3339))
	if kind != "" {
		q.Set("kind", kind)
	}
	var out AppliedChanges
	if err := c.call(ctx, call{op: "listAppliedChanges", method: "GET", path: "/v1/clearances?" + q.Encode(),
		retry: retryAny}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// MaxWait is the longest a Wait holds (the core's bound).
const MaxWait = 60 * time.Second

// Wait long-polls a change (GET /v1/clearances/{id}/wait): the answer as soon as its state is not known ("" : its
// state when the call arrives), or after timeout (1 s to MaxWait; 0 is the core's default, 30 s) with Changed
// false. For any subject kind (a Terraform run, an Argo sync); the same callers as Clearance. The attempt's
// deadline is Options.Timeout past the wait. A read: retried as an evaluation is.
func (c *Client) Wait(ctx context.Context, changeID, known string, timeout time.Duration) (*WaitAnswer, error) {
	if timeout < 0 || timeout > MaxWait || (timeout > 0 && timeout < time.Second) {
		return nil, fmt.Errorf("clearance client: a wait is 1s to %s", MaxWait)
	}
	q := url.Values{}
	if known != "" {
		q.Set("state", known)
	}
	hold := 30 * time.Second
	if timeout > 0 {
		hold = timeout.Truncate(time.Second)
		q.Set("timeout", strconv.Itoa(int(hold/time.Second)))
	}
	path := "/v1/clearances/" + url.PathEscape(changeID) + "/wait"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var out WaitAnswer
	if err := c.call(ctx, call{op: "waitClearance", method: "GET", path: path, retry: retryAny, hold: hold},
		&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Keys is the clearance token verification keys (GET /v1/keys, a JWKS): what a verifier checks tokens with
// offline.
func (c *Client) Keys(ctx context.Context) (*JWKS, error) {
	// Not into JWKS: a key of another kind may have any JSON type in a member that is text in ours.
	var set struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if err := c.call(ctx, call{op: "getKeys", method: "GET", path: "/v1/keys", retry: retryAny}, &set); err != nil {
		return nil, err
	}
	var out JWKS
	if set.Keys != nil {
		out.Keys = make([]JWK, 0, len(set.Keys))
	}
	for i, m := range set.Keys {
		k, err := servedJWK(m, c.opt.StrictResponses)
		if err != nil {
			return nil, &ResponseError{Op: "getKeys", Status: http.StatusOK, Err: fmt.Errorf("keys[%d]: %w", i, err)}
		}
		out.Keys = append(out.Keys, k)
	}
	return &out, nil
}

// servedJWK is an entry of the key set as a JWK. kty must be text, and so must x, y and kid of a key of ours (kty, crv, alg
// and use decide which one is, as in internal/token/jwks.go). Another member that is empty or no text is kept as its JSON: a
// reader takes a key without alg for one of ours, so alg: "" or alg: null must not look like none. strict refuses an unknown
// member of a key of ours; another kind has others.
func servedJWK(m map[string]json.RawMessage, strict bool) (JWK, error) {
	var k JWK
	if raw, there := m["kty"]; there {
		var kty *string
		if err := json.Unmarshal(raw, &kty); err != nil || kty == nil {
			return k, errors.New("kty is not text")
		}
		k.Kty = *kty
	}
	members := map[string]*string{"crv": &k.Crv, "x": &k.X, "y": &k.Y, "kid": &k.Kid, "alg": &k.Alg, "use": &k.Use}
	for name, to := range members {
		raw, there := m[name]
		if !there {
			continue
		}
		if json.Unmarshal(raw, to) != nil || *to == "" {
			*to = string(raw)
		}
	}
	ours := k.Kty == "EC" && k.Crv == "P-256" && (k.Alg == "" || k.Alg == "ES256") && (k.Use == "" || k.Use == "sig")
	if ours {
		for _, name := range []string{"x", "y", "kid"} {
			raw, there := m[name]
			if !there {
				continue
			}
			var v *string
			if err := json.Unmarshal(raw, &v); err != nil || v == nil {
				return k, fmt.Errorf("%s is not text", name)
			}
			*members[name] = *v
		}
	}
	if strict && ours {
		for name := range m {
			if _, known := members[name]; !known && name != "kty" {
				return k, fmt.Errorf("unknown field %q", name)
			}
		}
	}
	return k, nil
}

// Healthz is GET /healthz. Probes bypass the breaker and do not move it.
func (c *Client) Healthz(ctx context.Context) (*Health, error) {
	var out Health
	if err := c.call(ctx, call{op: "healthz", method: "GET", path: "/healthz", retry: retryAny, probe: true},
		&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Readyz is GET /readyz; a not-ready core (503) is ErrCoreUnavailable. Bypasses the breaker.
func (c *Client) Readyz(ctx context.Context) (*Ready, error) {
	var out Ready
	if err := c.call(ctx, call{op: "readyz", method: "GET", path: "/readyz", retry: retryAny, probe: true},
		&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// -- transport -----------------------------------------------------------------------------------------------------

type retryClass int

const (
	// retryAny: connection failures, timeouts and 502/503/504 (the call is safe to repeat).
	retryAny retryClass = iota
	// retryUnsent: only a failed dial (nothing was sent) and a 503 (the core said it did not act).
	retryUnsent
)

type call struct {
	op, method, path string
	body             any
	onBehalfOf       string
	retry            retryClass
	probe            bool          // a health probe: no breaker
	hold             time.Duration // a long poll: how long the core may hold the call, added to the timeout
}

// attemptResult is one attempt's outcome: err is final unless unavailable is set.
type attemptResult struct {
	err         error
	unavailable *UnavailableError
	retryable   bool
	unsent      bool // err came before anything was sent
	// rateLimited: err is the core's 429 (it did not act on the request); wait is its Retry-After.
	rateLimited bool
	wait        time.Duration
	// busy: unavailable is the core's 503 with a Retry-After (it did not act on the request: its writes in flight were
	// full, or it is starting); wait is the Retry-After.
	busy bool
}

func (c *Client) call(ctx context.Context, cl call, out any) error {
	var payload []byte
	if cl.body != nil {
		var err error
		if payload, err = json.Marshal(cl.body); err != nil {
			return fmt.Errorf("clearance client: encoding the %s request: %w", cl.op, err)
		}
	}
	probe := false
	if !cl.probe {
		ok, isProbe := c.breaker.allow()
		if !ok {
			return &UnavailableError{Op: cl.op, Reason: ReasonBreakerOpen}
		}
		probe = isProbe
	}
	var last *UnavailableError
	for attempt := 1; attempt <= 1+c.opt.Retries; attempt++ {
		res := c.attempt(ctx, cl, payload, out)
		if res.unavailable != nil && ctx.Err() != nil {
			// The caller's context ended: no verdict on the core.
			c.breaker.cancel(probe)
			return fmt.Errorf("clearance client: %s: %w", cl.op, ctx.Err())
		}
		if res.unsent {
			// Nothing was sent (no token, a bad request): no verdict on the core either.
			c.breaker.cancel(probe)
			return res.err
		}
		if res.rateLimited && attempt <= c.opt.Retries && c.mayWait(ctx, res.wait) {
			// A 429 (the sender is over its rate) is an answer, not an outage, and the core did not act on the request, so
			// every call may be sent again once the Retry-After has passed. A wait past maxRetryAfter or past the caller's
			// deadline is not made here: the *APIError carries RetryAfter for the caller to keep the request and send it later.
			select {
			case <-ctx.Done():
				c.breaker.cancel(probe)
				return fmt.Errorf("clearance client: %s: %w", cl.op, ctx.Err())
			case <-time.After(res.wait):
			}
			continue
		}
		if res.busy {
			// A 503 with Retry-After is the core shedding load before it acted (SC-9): an answer, not an outage, so it
			// does not move the breaker. It is waited out and sent again like a 429; past the retries, or a wait past
			// maxRetryAfter or the caller's deadline, the *UnavailableError carries RetryAfter for the caller to keep
			// the request and send it later.
			res.unavailable.Attempts = attempt
			if attempt <= c.opt.Retries && c.mayWait(ctx, res.wait) {
				select {
				case <-ctx.Done():
					c.breaker.cancel(probe)
					return fmt.Errorf("clearance client: %s: %w", cl.op, ctx.Err())
				case <-time.After(res.wait):
				}
				continue
			}
			if !cl.probe {
				c.breaker.done(probe, false)
			}
			return res.unavailable
		}
		if res.unavailable == nil {
			if !cl.probe {
				c.breaker.done(probe, false)
			}
			return res.err
		}
		res.unavailable.Attempts = attempt
		last = res.unavailable
		if !res.retryable {
			break
		}
		if attempt <= c.opt.Retries && c.opt.RetryBackoff > 0 {
			select {
			case <-ctx.Done():
				c.breaker.cancel(probe)
				return fmt.Errorf("clearance client: %s: %w", cl.op, ctx.Err())
			case <-time.After(backoff(c.opt.RetryBackoff, c.opt.RetryBackoffMax, attempt)):
			}
		}
	}
	if !cl.probe {
		c.breaker.done(probe, true)
	}
	return last
}

// maxRetryAfter is the longest Retry-After a call waits out itself before sending again; a longer one is returned.
const maxRetryAfter = 10 * time.Second

// mayWait says whether a call waits d itself: d is at most maxRetryAfter and ends before the caller's deadline.
func (c *Client) mayWait(ctx context.Context, d time.Duration) bool {
	if d > maxRetryAfter {
		return false
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= d {
		return false
	}
	return true
}

// retryAfter reads a 429's or a 503's Retry-After: whole seconds or an HTTP date. ok is false when it is absent or
// unreadable: such a 429 (a cap counted by the hour, say) is not waited out by the client.
func retryAfter(h string, now time.Time) (d time.Duration, ok bool) {
	h = strings.TrimSpace(h)
	if n, err := strconv.Atoi(h); err == nil && n >= 0 {
		return time.Duration(n) * time.Second, true
	}
	if t, err := http.ParseTime(h); err == nil {
		return max(0, t.Sub(now)), true
	}
	return 0, false
}

// backoff is the wait before retry n (n >= 1): random in [d/2, d], d = base*2^(n-1) capped at ceiling.
func backoff(base, ceiling time.Duration, n int) time.Duration {
	d := base
	for i := 1; i < n && d < ceiling; i++ {
		d *= 2
	}
	if d > ceiling {
		d = ceiling
	}
	if d < 2 {
		return d
	}
	return d/2 + rand.N(d/2+1)
}

func (c *Client) attempt(ctx context.Context, cl call, payload []byte, out any) attemptResult {
	actx, cancel := context.WithTimeout(ctx, c.opt.Timeout+cl.hold)
	defer cancel()
	var rd io.Reader
	if payload != nil {
		rd = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(actx, cl.method, c.base+cl.path, rd)
	if err != nil {
		return attemptResult{err: fmt.Errorf("clearance client: %s: %w", cl.op, err), unsent: true}
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.opt.UserAgent)
	if c.opt.Provider != "" && c.opt.ProviderVersion != "" {
		req.Header.Set("Clearance-Provider", c.opt.Provider+"/"+c.opt.ProviderVersion)
	}
	if cl.onBehalfOf != "" {
		req.Header.Set(c.opt.OnBehalfOfHeader, cl.onBehalfOf)
	}
	if c.opt.Token != nil {
		tok, err := c.opt.Token.Token(ctx)
		if err == nil {
			err = validToken(tok)
		}
		if err != nil {
			return attemptResult{err: fmt.Errorf("%w: %s: %v", ErrToken, cl.op, err), unsent: true}
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		u := &UnavailableError{Op: cl.op, Reason: ReasonConnection, Err: err}
		if isTimeout(err) {
			u.Reason = ReasonTimeout
		}
		return attemptResult{unavailable: u, retryable: cl.retry == retryAny || isDialError(err)}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, c.opt.MaxResponseBytes+1))
	if err != nil {
		// The answer did not arrive whole: the core may have acted, so this is retried only as a timeout is.
		u := &UnavailableError{Op: cl.op, Reason: ReasonConnection, Err: err}
		if isTimeout(err) {
			u.Reason = ReasonTimeout
		}
		return attemptResult{unavailable: u, retryable: cl.retry == retryAny}
	}
	if int64(len(raw)) > c.opt.MaxResponseBytes {
		return attemptResult{err: &ResponseError{Op: cl.op, Status: resp.StatusCode,
			Err: fmt.Errorf("the body is over %d bytes", c.opt.MaxResponseBytes)}}
	}
	switch s := resp.StatusCode; {
	case s == http.StatusOK:
		if err := c.decode(raw, out); err != nil {
			return attemptResult{err: &ResponseError{Op: cl.op, Status: s, Err: err}}
		}
		return attemptResult{}
	case s >= 400 && s < 500:
		var eb errorBody
		msg := http.StatusText(s)
		if json.Unmarshal(raw, &eb) == nil && eb.Error != "" {
			msg = eb.Error
		}
		ae := &APIError{Op: cl.op, Status: s, Message: msg, Code: eb.Code, Rule: eb.Rule, Hint: eb.Hint, Docs: eb.Docs}
		if s == http.StatusTooManyRequests {
			var waitable bool
			ae.RetryAfter, waitable = retryAfter(resp.Header.Get("Retry-After"), c.opt.Clock())
			return attemptResult{err: ae, rateLimited: waitable, wait: ae.RetryAfter}
		}
		return attemptResult{err: ae}
	case s >= 500:
		retry := s == http.StatusServiceUnavailable ||
			(cl.retry == retryAny && (s == http.StatusBadGateway || s == http.StatusGatewayTimeout))
		var eb errorBody
		var cause error
		if json.Unmarshal(raw, &eb) == nil && eb.Error != "" {
			cause = errors.New(eb.Error)
		}
		u := &UnavailableError{Op: cl.op, Reason: ReasonServerError, Status: s, Err: cause}
		if s == http.StatusServiceUnavailable {
			if d, ok := retryAfter(resp.Header.Get("Retry-After"), c.opt.Clock()); ok && d > 0 {
				u.RetryAfter = d
				return attemptResult{unavailable: u, busy: true, wait: d}
			}
		}
		return attemptResult{unavailable: u, retryable: retry}
	default:
		return attemptResult{err: &ResponseError{Op: cl.op, Status: s, Err: errors.New("unexpected status")}}
	}
}

// decode decodes exactly one JSON value into out, tolerating unknown fields unless
// Options.StrictResponses.
func (c *Client) decode(raw []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if c.opt.StrictResponses {
		dec.DisallowUnknownFields()
	}
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// isDialError is a failure to connect: the request was never sent.
func isDialError(err error) bool {
	var oe *net.OpError
	return errors.As(err, &oe) && oe.Op == "dial"
}
