package server

import (
	"net/http"
	"slices"
	"strings"

	"github.com/jfillman/clearance/internal/decide"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/githubapp"
	"github.com/jfillman/clearance/internal/hcprun"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/provenance"
	"github.com/jfillman/clearance/internal/receipt"
	"github.com/jfillman/clearance/internal/review"
	"github.com/jfillman/clearance/internal/sampling"
	"github.com/jfillman/clearance/internal/token"
)

// How a route authenticates its caller.
const (
	AuthNone      = "none"             // /healthz, /readyz
	AuthBearer    = "bearer"           // any principal the Authenticator accepts; the handler decides who may
	AuthProvider  = "provider"         // a bearer token whose principal is a registered provider
	AuthSignature = "github-signature" // the GitHub App's HMAC (X-Hub-Signature-256), no bearer token
	AuthHCP       = "hcp-signature"    // the HCP Terraform run task's HMAC (X-TFC-Task-Signature), no bearer token
)

// Body caps of this package's routes; the R-1c routes keep their own.
const (
	MaxEvaluationBody = decide.MaxRequestBytes
	MaxOutcomeBody    = 64 << 10
	MaxRecordBody     = 256 << 10
	DefaultMaxBody    = 64 << 10
)

// OneOf is a Response body that may be any one of several Go types: the contract says oneOf over their schemas.
type OneOf []any

// Response is one documented answer of a route.
type Response struct {
	Status      int
	Description string
	Body        any // a value of the body's Go type; nil = no schema
}

// Route is one entry of the route table: what the mux serves and what the contract says.
type Route struct {
	Method, Path, OperationID, Summary string
	Auth                               string
	MaxBody                            int64
	// Request is a value of the request body's Go type (strictly decoded); nil with RequestNote set is a body the
	// handler parses itself (an R-1c route whose request has no JSON-tagged Go type), documented as an object.
	Request any
	// RequestAlso are values of the other Go types the route's body may have (GW-8): the contract says anyOf the
	// Request's schema (the strict, native one, first) and these, which are read leniently, and RequestAlsoNote says
	// who sends which. Only the first, Request, is a client's request model; the others are separate models.
	RequestAlso     []any
	RequestAlsoNote string
	RequestNote     string
	Responses       []Response
	// Query are the query parameters it takes, documented in the contract (the handler checks them).
	Query []QueryParam
	// LongPoll is a route that holds the request open (up to MaxWait): its handler deadline and write deadline are
	// extended past HandlerTimeout and WriteTimeout for it alone.
	LongPoll bool
	// Decides marks a route that makes or records a decision, registers a change or issues a clearance token. A core in
	// hosted-recorder mode (C-21) answers it 501 not-in-this-mode; a test walks this table so a new route must be classified.
	Decides bool
	serve   func(*Server) http.HandlerFunc // nil: a mounted R-1c handler
}

// QueryParam is one documented query parameter.
type QueryParam struct {
	Name, Description string
	Integer           bool
}

// Pattern is the route's ServeMux pattern.
func (r Route) Pattern() string { return r.Method + " " + r.Path }

// matches reports whether path fits the route's path, a {name} segment matching any one non-empty segment.
func (r Route) matches(path string) bool {
	want, got := strings.Split(r.Path, "/"), strings.Split(path, "/")
	if len(want) != len(got) {
		return false
	}
	for i := range want {
		if strings.HasPrefix(want[i], "{") {
			if got[i] == "" {
				return false
			}
		} else if want[i] != got[i] {
			return false
		}
	}
	return true
}

// Routes is the route table, in contract order. The slice is shared: do not modify it.
func Routes() []Route { return routeTable }

var errs = func(codes ...int) []Response {
	text := map[int]string{
		400: "the body is not valid (strict decoding, or a field the route refuses)",
		401: "no bearer token, or one the authenticator refused",
		403: "the caller may not do this",
		404: "no such resource",
		409: "the request conflicts with what is recorded",
		412: "the provider's Clearance-Provider version is outside the range this core accepts (code provider_version_unsupported)",
		413: "the body is over the route's cap",
		503: "the store could not record it: treat as unreachable (fail closed)",
	}
	out := make([]Response, 0, len(codes)+1)
	for _, c := range codes {
		out = append(out, Response{c, text[c], ErrorResponse{}})
	}
	if !slices.Contains(codes, 412) {
		// providerVersion wraps every route (N-6c): any call may carry Clearance-Provider.
		out = append(out, Response{412, text[412], ErrorResponse{}})
	}
	return out
}

// freshErr is the 401 of a person's write: the token, or (DG-AUTH-NOT-FRESH, with max_age and age) a sign-in older than
// the deployment allows for the action. Only a clear and break-glass have a limit; tokenErr is the 401 of the other writes.
var freshErr = Response{401, "no bearer token, one the authenticator refused, or (rule DG-AUTH-NOT-FRESH, with max_age and age) " +
	"a sign-in older than CLEARANCE_FRESH_AUTH_* allows for this action: sign in again; with sign_in_time not-sent the token says no " +
	"sign-in time that counts, and signing in again does not help", gate.ErrorBody{}}

var tokenErr = Response{401, "no bearer token, or one the authenticator refused", gate.ErrorBody{}}

// personWrite is what every person write's description says about the headers it reads.
const personWrite = " The call may carry X-Clearance-Via (cli, web, slack, api, or a name from CLEARANCE_VIAS_EXTRA) and X-Clearance-Surface-Ref (at most 512 " +
	"bytes of printable text), recorded as claimed `surface` {via, ref}; a bad value is 400 (DG-VIA, DG-SURFACE-REF). " +
	"A delegate naming the person may forward their sign-in time in X-Clearance-Auth-Time (unix seconds), which " +
	"CLEARANCE_FRESH_AUTH_DELEGATES=require demands."

// suspectErr is the 503 of a gate or provenance write once a full verification of the chain found a bad record (FS-5): the
// store refuses every write. A restart does not clear it: the finding is kept until an operator clears it (CF-7).
var suspectErr = Response{503, "the evidence chain failed a full verification (chain-suspect): the core records nothing; a restart does not clear it: only an operator clears it, with clearance chain clear-suspect", ErrorResponse{}}

var gateErrs = []Response{
	{400, "a malformed change or reason", ErrorResponse{}},
	tokenErr,
	{403, "the caller is not a verifier, or may not decide this change", gate.ErrorBody{}},
	{404, "no such change, or a Clearance that keeps no changes (DG-OFF)", gate.ErrorBody{}},
	{409, "the change is not holding, or the person already approved it", gate.ErrorBody{}},
	{413, "the body is over the route's cap", ErrorResponse{}},
	{501, "hosted-recorder mode: the core makes no decisions (code not-in-this-mode)", ErrorResponse{}},
	suspectErr,
}

// clearErrs are gateErrs for the one of those routes that has a limit on the sign-in's age.
var clearErrs = func() []Response {
	out := slices.Clone(gateErrs)
	out[slices.IndexFunc(out, func(r Response) bool { return r.Status == 401 })] = freshErr
	return out
}()

var routeTable = []Route{
	{
		Method: "GET", Path: "/healthz", OperationID: "healthz", Auth: AuthNone, MaxBody: DefaultMaxBody,
		Summary:   "The process is up.",
		Responses: []Response{{200, "up", Health{}}},
		serve:     func(s *Server) http.HandlerFunc { return s.healthz },
	},
	{
		Method: "GET", Path: "/v1/version", OperationID: "getVersion", Auth: AuthBearer, MaxBody: DefaultMaxBody,
		Summary: "The core's release, its database schema (version, the oldest core that can run on it, the migrations applied: N-6) and " +
			"the compatibility table: for each release, its schema, whether it is no-rollback, and the provider versions its core accepts. " +
			"A provider sends its own as `Clearance-Provider: <program>/<version>` and a version outside the range is refused 412 with code " +
			"provider_version_unsupported. `clearance upgrade check` and doctor read this.",
		Responses: append([]Response{{200, "the version, schema and table", VersionResponse{}}}, errs(401, 503)...),
		serve:     func(s *Server) http.HandlerFunc { return s.version },
	},
	{
		Method: "GET", Path: "/readyz", OperationID: "readyz", Auth: AuthNone, MaxBody: DefaultMaxBody,
		Summary:   "The store answers and the policy is loaded. While the core starts (the chain verifies from genesis) it answers 503 with state verifying, verified and of, or state starting. Once a full verification of the chain finds a bad record it answers 503 with state chain-suspect, the first bad seq and the reason; a restart does not clear it: the restarted core starts in chain-suspect until an operator runs clearance chain clear-suspect. With CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START it answers 503 after a start until every witness has answered, with their names in ledger.comparison.unconfirmed.",
		Responses: []Response{{200, "ready", Ready{}}, {503, "not ready, still starting, or the chain is suspect", OneOf{Ready{}, Starting{}, Suspect{}}}},
		serve:     func(s *Server) http.HandlerFunc { return s.readyz },
	},
	{
		Method: "POST", Path: "/access/v1/evaluation", OperationID: "evaluate", Decides: true, Auth: AuthProvider,
		MaxBody: MaxEvaluationBody,
		Summary: "Decide one AuthZEN access evaluation (tool.call, session.spawn, session.open, model.call) and record " +
			"the decision in the evidence chain, sealed by the core. The answer carries decision_id, the record's seq, " +
			"for the outcome route. A provider registered with profile foreign sends a plain AuthZEN 1.0 request " +
			"instead (ForeignRequest: subject.id the agent's identity, action.name tools/call, resource.id the tool, " +
			"no context.now) and every refusal of it, an unparsable request included, is a 200 with decision false " +
			"and a reason code in context.reason, not a 400 (docs/core/binary-api.md, The foreign profile). A declared body over the cap " +
			"is a 413 before authentication with no record, like an authentication failure.",
		Request:     decide.EvaluationRequest{},
		RequestAlso: []any{decide.ForeignRequest{}},
		RequestAlsoNote: "Either shape. The native one (DecideEvaluationRequest) is closed: the core decodes it strictly and refuses an unknown member. " +
			"The foreign one (DecideForeignRequest) is open: the core ignores a member it does not know, so a body that mixes both is " +
			"accepted from a provider registered with profile foreign. The core reads the body by the provider's profile, not by its shape.",
		Responses: append([]Response{{200, "the decision", EvaluationResult{}}}, errs(400, 401, 403, 413, 503)...),
		serve:     func(s *Server) http.HandlerFunc { return s.evaluate },
	},
	{
		Method: "GET", Path: "/.well-known/authzen-configuration", OperationID: "getAuthzenConfiguration", Decides: true,
		Auth: AuthNone, MaxBody: DefaultMaxBody,
		Summary: "AuthZEN 1.0 PDP metadata (policy_decision_point, access_evaluation_endpoint) for a gateway to find " +
			"POST /access/v1/evaluation by. No authentication. The URLs are the configured CLEARANCE_AUTHZEN_PUBLIC_URL, never taken from the request; unset, 404.",
		Responses: append([]Response{{200, "the metadata", AuthzenConfiguration{}}}, errs(404)...),
		serve:     func(s *Server) http.HandlerFunc { return s.authzenConfiguration },
	},
	{
		Method: "POST", Path: "/v1/decisions/{id}/outcome", OperationID: "recordOutcome", Decides: true, Auth: AuthProvider,
		MaxBody: MaxOutcomeBody,
		Summary: "The call's result, effect (a pull request's receipt) and receipt, once, for an allowed decision this " +
			"provider asked for. Recorded as the decision's tool, linked by outcome_of; the identity fields are copied " +
			"from the decision record (verified), what the provider reports is claimed.",
		Request:   OutcomeRequest{},
		Responses: append([]Response{{200, "recorded", RecordRef{}}}, errs(400, 401, 403, 404, 409, 413, 503)...),
		serve:     func(s *Server) http.HandlerFunc { return s.outcome },
	},
	{
		Method: "POST", Path: "/v1/records", OperationID: "appendRecord", Auth: AuthProvider, MaxBody: MaxRecordBody,
		Summary: "A registered provider's own record (one of RecordKinds), sealed with that provider's name and version; " +
			"only provider and ts are verified. An identifier too long to index is a 400 and nothing is written. A deploy.readback " +
			"is taken only from the provider that registered the change it names (403), only for values the change's description " +
			"declares (400), and only after an outcome that says the change was applied (409)." +
			" A gate exemption asked for a cluster the provider may not speak for is recorded and refused (403).",
		Request: RecordRequest{},
		Responses: append([]Response{{200, "recorded", RecordRef{}},
			{429, "the sender (the registered provider's principal) is over its records rate (CLEARANCE_RECORDS_RATE, CLEARANCE_RECORDS_BURST): " +
				"nothing was written; the Retry-After header says in whole seconds when to send the same record again, and the error names the limit", ErrorResponse{}},
			{501, "hosted-recorder mode: a deploy.exception, deploy.degraded, deploy.outcome or deploy.readback record is the gate's to act on or check, which this mode does not run (code not-in-this-mode)", ErrorResponse{}},
			{503, "with a Retry-After header: the core is busy (its concurrent write slots, CLEARANCE_RECORDS_INFLIGHT, stayed full for CLEARANCE_RECORDS_INFLIGHT_WAIT): " +
				"nothing was written; send the same record again after Retry-After (whole seconds). Without Retry-After: the store could not record it: treat as unreachable (fail closed)", ErrorResponse{}}},
			errs(400, 401, 403, 409, 413)...),
		serve: func(s *Server) http.HandlerFunc { return s.records },
	},
	{
		Method: "PUT", Path: "/v1/definitions", OperationID: "publishDefinitions", Auth: AuthProvider,
		MaxBody: MaxDefinitionsBody,
		Summary: "The provider's whole set of cluster-pinned agent definitions (its Agent XR loader's pins and " +
			"rejections) replaces the set the core holds. The core decides each pin itself (schema, name, owner, " +
			"workload identity, not a bundled name) and records each change once as definition.load, " +
			"definition.unload or definition.reject; provenance then reads the pinned definitions. The optional " +
			"bundled list is the definitions that ship with the provider itself (name, build version, document): " +
			"decided with the same schema, held beside the pins (a pin cannot shadow one) and recorded the same " +
			"way; absent keeps the provider's earlier bundled set. Only the provider registered with " +
			"definitions: true.",
		Request:   DefinitionsRequest{},
		Responses: append([]Response{{200, "what changed", DefinitionsResult{}}}, errs(400, 401, 403, 404, 413, 503)...),
		serve:     func(s *Server) http.HandlerFunc { return s.definitions },
	},
	{
		Method: "PUT", Path: "/v1/targets/{source}", OperationID: "publishTargets", Auth: AuthProvider,
		MaxBody: MaxTargetsBody,
		Summary: "The targets one source (a cluster's gitops render, an account's bootstrap) declares: the Map's registry " +
			"of what should be protected. Each target has an id, name, kind, group, environment, app, owner, registry " +
			"tier, the coverage scope its observations arrive under, the gates that guard it (type, instance, mode " +
			"enforce or flag) and the observers that watch it. The list replaces the set the core holds for that " +
			"source (an empty list withdraws it); other sources' are untouched. Validated strictly; a changed set is " +
			"one targets.load record carrying the set's digest, an unchanged one records nothing. Only a provider " +
			"registered with targets naming the source. clearance-api serves the union (GET /v1/targets).",
		Request:   TargetsRequest{},
		Responses: append([]Response{{200, "what was held, and whether it changed", TargetsResult{}}}, errs(400, 401, 403, 413, 503)...),
		serve:     func(s *Server) http.HandlerFunc { return s.publishTargets },
	},
	{
		Method: "POST", Path: "/v1/clearances", OperationID: "registerChange", Decides: true, Auth: AuthBearer,
		MaxBody: gate.MaxRegisterBody,
		Summary: "The clearance-gate check registers (or re-evaluates) a change to a protected environment; the caller " +
			"is a verifier (CLEARANCE_VERIFIERS).",
		RequestNote: "gate.ChangeRequest, schemas/change-request.schema.json (docs/gate.md): app, env, cluster, " +
			"repo (at most 512 bytes), pr, head, base, proposer, proposerKind, provenanceReason (why proposerKind is unknown, sent only with it: " +
			"unvouched-commits holds the change at tier 3 for one owner-group and one outside-group person, unrecorded-agent or no " +
			"reason denies it, DG-PROVENANCE), unvouchedCommits (the 40-hex commits no merged pull request contains, 1 to 250, " +
			"with unvouched-commits only), source ({authors, mergers, promoter}: the people behind the change, none of whom may clear it; grow-only: a re-registration adds, never removes), owner (at most 200 bytes), protected, treeDigest, paths, linesChanged, objects, " +
			"checks, policy, policyCommit, admission, agent, taskId, definition, subject (a saved Terraform plan: kind " +
			"terraform-plan, planDigest, planJsonDigest, workspace, versions, summary, targeted, variableSetDigest, " +
			"resources), description (SDK-2: a clearance.change-description/v1 of a kind loaded from a signed pack, in place of " +
			"treeDigest, objects, definition and subject; app, env, cluster, repo, pr, head and base default to its target and " +
			"source and must match them; a kind no pack in force has, or an item it does not list, is DG-UNBOUND); unknown fields are refused. protected: false is refused (DG-PROTECTED): Clearance decides " +
			"protection from CLEARANCE_PROTECTED_ENVIRONMENTS, and clears a change elsewhere at tier 0 (unprotected)",
		Responses: append([]Response{{200, "the change as recorded and, while it is cleared, its live clearance token (as getClearance answers it); render is there instead for a cleared manifest tree with no live token, past its horizon: a signed statement that the tree may be rendered, for the Argo CD plugin only, and never a clearance token", gate.RegisteredChange{}}}, gateErrs...),
	},
	{
		Method: "GET", Path: "/v1/clearances", OperationID: "listAppliedChanges", Auth: AuthProvider,
		MaxBody: DefaultMaxBody,
		Summary: "The changes on one target recorded applied in a time window (SDK-11, experimental): every change to the " +
			"scope and environment whose outcome says applied, with the outcome's time at or after since and before until, " +
			"in the order of their outcome records, at most 1000 (complete false: the window holds more). A change cleared " +
			"but not applied, or failed, is not listed. A CLI gate's readback folds them over its pre-apply inventory " +
			"(docs/cli-gate.md). kind keeps one subject kind. For a registered provider whose protection entries name the " +
			"caller for the scope (\"<principal glob>=<scope>\", as GET /v1/protection reads), or an admin; people read " +
			"changes through clearance-api.",
		Query: []QueryParam{
			{Name: "target", Description: "<scope>/<environment>: the description's target.scope (a change's cluster) and environment"},
			{Name: "applied", Description: "true (required): only changes whose outcome says applied"},
			{Name: "since", Description: "RFC 3339: the window's start, inclusive (outcome time, to the second)"},
			{Name: "until", Description: "RFC 3339: the window's end, exclusive"},
			{Name: "kind", Description: "optional: only changes of this subject kind"},
		},
		Responses: []Response{{200, "the applied changes in outcome order, and whether that is all of them", gate.AppliedChanges{}},
			{400, "a target, applied, since, until or kind that is not valid, or an unknown parameter", ErrorResponse{}},
			errs(401)[0], {403, "not a registered provider, or one whose protection entries do not name the caller for the scope", ErrorResponse{}},
			{404, "a Clearance that keeps no changes (DG-OFF)", gate.ErrorBody{}}, errs(503)[0]},
		serve: func(s *Server) http.HandlerFunc { return s.listAppliedChanges },
	},
	{
		Method: "GET", Path: "/v1/clearances/{change_id}", OperationID: "getClearance", Auth: AuthBearer,
		MaxBody: DefaultMaxBody,
		Summary: "A change's state and its live clearance token (a DSSE envelope and its JWT projection; null when " +
			"the change is not cleared, its token was revoked by a new head, or it lapsed). For a registered provider " +
			"and the verifier that registered the change; people read changes through clearance-api. A token with " +
			"less than half its life left is re-issued (same nonce) before it is returned.",
		Responses: []Response{{200, "the change and its token", gate.ClearanceAnswer{}}, errs(401)[0], errs(403)[0],
			{404, "no such change, or a Clearance that keeps no changes (DG-OFF)", gate.ErrorBody{}}, errs(503)[0]},
		serve: func(s *Server) http.HandlerFunc { return s.getClearance },
	},
	{
		Method: "GET", Path: "/v1/clearances/{change_id}/wait", OperationID: "waitClearance", Auth: AuthBearer,
		MaxBody: DefaultMaxBody, LongPoll: true,
		Summary: "Long-poll a change: the same answer as getClearance, returned as soon as the change's state is not " +
			"`state` (default: its state when the call arrived), or after `timeout` seconds (1 to 60, default 30) " +
			"with changed false. For any subject kind; the same callers as getClearance. The core is the one writer, " +
			"so it wakes the call on the write itself (an in-process notifier), never by polling the database.",
		Query: []QueryParam{
			{Name: "state", Description: "the state the caller last saw: answer at once if the change is in another"},
			{Name: "timeout", Description: "seconds to hold the call, 1 to 60 (default 30)", Integer: true},
		},
		Responses: []Response{{200, "the change, its token, and whether it changed", WaitAnswer{}},
			{400, "a timeout or state that is not valid", ErrorResponse{}}, errs(401)[0], errs(403)[0],
			{404, "no such change, or a Clearance that keeps no changes (DG-OFF)", gate.ErrorBody{}},
			{503, "the store could not be read, or too many calls are waiting", ErrorResponse{}}},
		serve: func(s *Server) http.HandlerFunc { return s.waitClearance },
	},
	{
		Method: "POST", Path: "/v1/clearances/{change_id}/outcome", OperationID: "recordChangeOutcome", Decides: true, Auth: AuthBearer,
		MaxBody: gate.MaxOutcomeBody,
		Summary: "The outcome of a cleared terraform-plan change's apply, once, from the principal that registered " +
			"the change: whether it ran, the sha256 of the plan file applied, the resources from the apply's JSON log, " +
			"when it started and finished, and its error. Recorded as deploy.outcome with matched (verified: the " +
			"applied digest is the cleared one); a mismatch is also a deploy.exception of kind digest-mismatch. A " +
			"second outcome is DG-STATE.",
		Request: gate.OutcomeRequest{},
		Responses: []Response{{200, "the change with its outcome, and the records' seqs", gate.OutcomeResult{}},
			{400, "a malformed body, or a change that is not a terraform-plan (DG-SUBJECT)", gate.ErrorBody{}},
			errs(401)[0], {403, "the caller did not register this change", gate.ErrorBody{}},
			{404, "no such change, or a Clearance that keeps no changes (DG-OFF)", gate.ErrorBody{}},
			{409, "the change is not cleared, or its outcome is already recorded (DG-STATE)", gate.ErrorBody{}},
			errs(413)[0], {501, "hosted-recorder mode: the core makes no decisions (code not-in-this-mode)", ErrorResponse{}}, suspectErr},
	},
	{
		Method: "POST", Path: "/v1/clearances/{change_id}/clear", OperationID: "clearChange", Decides: true, Auth: AuthBearer,
		MaxBody: gate.MaxPersonBody,
		Summary: "A person (or a delegate naming one in the on-behalf-of header) approves a holding change. The body is " +
			"empty or {\"reason\": string}: a note recorded on deploy.clear as claimed." + personWrite,
		RequestNote: `{"reason"?: string}`,
		Responses:   append([]Response{{200, "the change and the record's seq", gate.Decided{}}}, clearErrs...),
	},
	{
		Method: "POST", Path: "/v1/clearances/{change_id}/deny", OperationID: "denyChange", Decides: true, Auth: AuthBearer,
		MaxBody:     gate.MaxPersonBody,
		Summary:     "A person who could clear a holding change denies it, with a reason." + personWrite,
		RequestNote: `{"reason": string}`,
		Responses:   append([]Response{{200, "the change and the record's seq", gate.Decided{}}}, gateErrs...),
	},
	{
		Method: "POST", Path: "/v1/breakglass", OperationID: "openBreakglass", Decides: true, Auth: AuthBearer,
		MaxBody: gate.MaxBreakglassBody,
		Summary: "An admin (CLEARANCE_ADMINS), or a delegate naming one in the on-behalf-of header, opens a " +
			"break-glass window on one protected environment: a reason, a TTL (a Go duration, at most " +
			"CLEARANCE_BREAKGLASS_MAX_TTL, never over 4h) and the cluster and env. Recorded as breakglass.open and " +
			"committed before the answer, so the record precedes every change it covers. It clears nothing; " +
			"exceptions inside it carry its id. At the TTL the core reconciles it (breakglass.close)." + personWrite,
		Request: gate.BreakglassRequest{},
		Responses: []Response{{200, "the open window", gate.Breakglass{}},
			{400, "a malformed body, a TTL out of range, or an environment that is not protected", gate.ErrorBody{}},
			freshErr, {403, "not an admin, or a delegate naming no admin", gate.ErrorBody{}},
			{404, "a Clearance that keeps no changes (DG-OFF)", gate.ErrorBody{}},
			{409, "a window is already open on that environment", gate.ErrorBody{}}, errs(413)[0], suspectErr},
	},
	{
		Method: "POST", Path: "/v1/breakglass/{id}/close", OperationID: "closeBreakglass", Decides: true, Auth: AuthBearer,
		MaxBody: gate.MaxPersonBody,
		Summary: "An admin closes a break-glass window early; it is reconciled at once (breakglass.close lists what " +
			"the record store knows changed in the window)." + personWrite,
		Responses: []Response{{200, "the closed window", gate.Breakglass{}}, freshErr,
			{403, "not an admin", gate.ErrorBody{}}, {404, "no such window", gate.ErrorBody{}},
			{409, "the window is already closed", gate.ErrorBody{}}, suspectErr},
	},
	{
		Method: "POST", Path: "/v1/observations/{seq}/resolution", OperationID: "setObservationResolution", Decides: true, Auth: AuthBearer,
		MaxBody: gate.MaxResolutionBody,
		Summary: "A person (an admin, CLEARANCE_ADMINS, or a delegate naming one in the on-behalf-of header) sets how an " +
			"observed change ended: state (reverted, ratified, declared-break-glass, still-live) and, for reverted, its " +
			"cause (agent-caused, policy-triggered, human-initiated, automated-remediation, requirement-changed, " +
			"external-dependency, unattributed), with an optional note. Recorded as a resolution record about the " +
			"observation, naming the person (principal, initiator, resolution.by). Append-only: an edit is another " +
			"record about the same seq, and the newest wins when it is read; the earlier ones stay in the chain. The seq may " +
			"also be a gate exception (deploy.exception of kind out-of-band, drift, untraced-apply or digest-mismatch), " +
			"resolved in the scope of its destination (cluster, else workspace backend/key#name); attempted-refused and " +
			"monitoring-protection exceptions are not resolved this way." + personWrite,
		Request: gate.ResolutionRequest{},
		Responses: []Response{{200, "the record written, naming the person", gate.ResolutionRecorded{}},
			{400, "a state or cause outside the vocabulary, or a body that is not {state, cause?, note?}", gate.ErrorBody{}},
			tokenErr, {403, "not an admin, or a delegate naming none", gate.ErrorBody{}},
			{404, "no such observation (the seq is neither an observation nor a resolvable gate exception), or a Clearance that keeps no changes (DG-OFF)", gate.ErrorBody{}},
			errs(413)[0], suspectErr},
	},
	{
		Method: "POST", Path: "/v1/observations/resolutions", OperationID: "setObservationResolutions", Decides: true, Auth: AuthBearer,
		MaxBody: gate.MaxBulkResolutionBody,
		Summary: "Bulk resolution: a person (an admin, CLEARANCE_ADMINS, or a delegate naming one in the on-behalf-of " +
			"header) resolves up to 200 observations or gate exceptions at once with the same state, cause and note as " +
			"POST /v1/observations/{seq}/resolution. Each item gets a resolution record of its own, exactly as the " +
			"single route writes it (about that seq, naming the person), never one record for many; every record of the " +
			"call carries the same resolution.batch {id, size}. The records are written in one transaction. The answer " +
			"names the batch and, for each item, the record written (recorded), why it was skipped (skipped: not an " +
			"observation or a resolvable exception, a seq named twice, or its newest resolution already has the same " +
			"state, cause and note) or why its record was refused (failed). The same validation as the single route: a " +
			"state or cause outside the vocabulary, or reverted without a cause, refuses the whole call with 400." + personWrite,
		Request: gate.BulkResolutionRequest{},
		Responses: []Response{{200, "the batch id and each item's outcome", gate.BulkResolutionResult{}},
			{400, "no items, more than 200, a state or cause outside the vocabulary, or a body that is not {items, state, cause?, note?}", gate.ErrorBody{}},
			tokenErr, {403, "not an admin, or a delegate naming none", gate.ErrorBody{}},
			{404, "a Clearance that keeps no changes (DG-OFF)", gate.ErrorBody{}},
			errs(413)[0], suspectErr},
	},
	{
		Method: "GET", Path: "/v1/breakglass", OperationID: "listBreakglass", Auth: AuthBearer,
		MaxBody: DefaultMaxBody,
		Summary: "The break-glass windows open now (?cluster= narrows them), for a registered provider that honours " +
			"break-glass and for admins.",
		Responses: []Response{{200, "the open windows", BreakglassList{}}, errs(400)[0], errs(401)[0], errs(403)[0],
			{404, "a Clearance that keeps no changes", ErrorResponse{}}, errs(503)[0]},
		serve: func(s *Server) http.HandlerFunc { return s.listBreakglass },
	},
	{
		Method: "GET", Path: "/v1/keys", OperationID: "getKeys", Decides: true, Auth: AuthNone, MaxBody: DefaultMaxBody,
		Summary: "The clearance token verification keys, a JWKS (EC P-256, ES256, kid = the RFC 7638 thumbprint): the " +
			"key in use and keys retired within the last 24 hours, never a revoked one (POST /v1/keys/{kid}/revoke). Public: a verifier checks tokens offline with it.",
		Responses: append([]Response{{200, "the key set", token.JWKS{}}, {501, "hosted-recorder mode: the core signs no clearance token (code not-in-this-mode)", ErrorResponse{}}}, errs(503)...),
		serve:     func(s *Server) http.HandlerFunc { return s.keys },
	},
	{
		Method: "GET", Path: "/v1/ledger/keys", OperationID: "getLedgerKeys", Auth: AuthNone, MaxBody: DefaultMaxBody,
		Summary: "The evidence ledger's log public keys (C-19): every key the log ever signed checkpoints with, oldest first, retired ones " +
			"included so old checkpoints stay verifiable. key_id is k plus the first 16 hex of the SHA-256 of the raw key, public_key is standard base64 of " +
			"the raw 32-byte Ed25519 key, not_before and not_after are RFC 3339 UTC, not_after is null for the newest key: the key in use or, during a rotation (C-20), the pending key, whose not_before is still ahead and equals the not_after of the key in use. Public like GET /v1/keys " +
			"(a deployment guards it with its network policy). 503 {\"error\":\"ledger key not minted\"} until the core has minted its key (a GET never " +
			"mints); 404 when the ledger key is not minted by the core (CLEARANCE_LEDGER_KEY_SOURCE is file). Cache-Control: no-cache, with an ETag.",
		Responses: []Response{{200, "the keys", ledger.PublishedKeys{}}, {404, "the core does not mint its ledger key", ErrorResponse{}},
			{503, "no key is minted yet, or the store could not be read", ErrorResponse{}}},
		serve: func(s *Server) http.HandlerFunc { return s.ledgerKeys(false) },
	},
	{
		Method: "GET", Path: "/v1/ledger/vkeys", OperationID: "getLedgerVKeys", Auth: AuthNone, MaxBody: DefaultMaxBody,
		Summary: "The same keys as GET /v1/ledger/keys as text/plain: one C2SP signed-note verifier key per line, oldest first, under the log's " +
			"origin: the file `clearance verify --log-keys` and a witness's logs file take. The answers are the same (503 before a key is minted, 404 when " +
			"the core does not mint it).",
		Responses: []Response{{200, "text/plain: one vkey per line", PlainText("")}, {404, "the core does not mint its ledger key", ErrorResponse{}},
			{503, "no key is minted yet, or the store could not be read", ErrorResponse{}}},
		serve: func(s *Server) http.HandlerFunc { return s.ledgerKeys(true) },
	},
	{
		Method: "POST", Path: "/v1/ledger/keys/rotate", OperationID: "rotateLedgerKey", Auth: AuthBearer, MaxBody: MaxRevokeBody,
		Summary: "An admin (CLEARANCE_ADMINS, or a delegate naming one) rotates the evidence ledger's minted log key (C-20). The core mints the next " +
			"key and publishes it in GET /v1/ledger/keys with not_before ahead by CLEARANCE_LEDGER_KEY_ROTATION_LEAD (default 10m), the window for every " +
			"witness to learn it, and sets the key in use's not_after to that instant, in one transaction with a ledger.key.rotate chain record, written " +
			"before the answer. The core signs checkpoints with the old key until not_before and then with the new one, with no restart. " +
			"emergency: true (a reason is required) starts the new key now, with no lead, for a key that may have leaked: a witness that has not " +
			"learned the new key rejects its checkpoints until it does. An emergency rotation while a routine one is pending supersedes it: the pending key is " +
			"closed at its own not_before (a zero-length period, never used, still listed), the key in use is closed now, and the answer names it in supersedes. " +
			"409 for a routine rotation while another is pending (its key has not started signing) " +
			"or when the log already holds 1,000 keys. 404 when the log key is not minted (CLEARANCE_LEDGER_KEY_SOURCE is file: rotate it by hand).",
		Request: LedgerKeyRotateRequest{},
		Responses: append([]Response{{200, "the pending key", LedgerKeyRotated{}}, {404, "the log key is not minted by the core", ErrorResponse{}},
			{409, "a rotation is already pending, or the log holds the most keys it may", ErrorResponse{}}}, errs(400, 401, 403, 413, 503)...),
		serve: func(s *Server) http.HandlerFunc { return s.rotateLedgerKey },
	},
	{
		Method: "POST", Path: "/v1/clearance-policy/explain", OperationID: "explainClearancePolicy", Decides: true, Auth: AuthBearer,
		MaxBody: gate.MaxRegisterBody,
		Summary: "What the deployment gate's baseline rules make of a change description (beta): its tier and every rule " +
			"that set a tier, each with what it fired on. For a manifest-tree or terraform-plan description, or one of a " +
			"kind loaded from a signed pack (SDK-2: then also the rules that fired with their classes, and the pack); any other " +
			"kind is DG-UNBOUND. Stateless: nothing is registered, recorded or cleared, and a " +
			"repository's clearance.yaml, the changed paths, the proposer and the checks are not part of it. A person, " +
			"or a delegate naming one. It is the deciding core's own baseline that answers, so a hosted recorder, which decides " +
			"nothing, answers 501. This is not GET /v1/policy/explain, which dry-runs an agent's tool call.",
		RequestNote: "a clearance.change-description/v1: {subject, target, items, source, describedBy}",
		Responses: []Response{{200, "the tier and the rules that set it", gate.Explanation{}},
			{400, "not a change description, or one the kind refuses to bind (DG-UNBOUND) or a consistency check refuses (DG-CONSISTENCY)", gate.ErrorBody{}},
			errs(401)[0], {403, "the caller is neither a person nor a delegate naming one", ErrorResponse{}}, errs(413)[0], errs(412)[0],
			{501, "hosted-recorder mode: the core makes no decisions (code not-in-this-mode)", ErrorResponse{}},
			{503, "descriptions over 64 KiB are explained one at a time, and this one waited 5 seconds for its turn (Retry-After)", ErrorResponse{}}},
	},
	{
		Method: "POST", Path: "/v1/definitions/review", OperationID: "reviewDefinition", Auth: AuthBearer,
		MaxBody: review.MaxBody,
		Summary: "Would Clearance load this agent definition, and how much more may its agent do than before " +
			"(definition-change tier). Stateless and unrecorded.",
		RequestNote: "{doc, old?, name?, owner?, path?}: the definition, the one it replaces, and its pin",
		Responses:   append([]Response{{200, "the review", review.Result{}}}, errs(400, 401, 403, 413)...),
	},
	{
		Method: "POST", Path: "/v1/provenance", OperationID: "verifyProvenance", Decides: true, Auth: AuthBearer,
		MaxBody: provenance.MaxBody,
		Summary: "The agent-identity and agent-scope verdicts for a pull request, from the receipts Clearance " +
			"recorded; the caller is a verifier. Recorded as provenance.verify.",
		RequestNote: "provenance.Request: {repo (at most 512 bytes), pr, head, paths, author?, trailers?, coauthors?: [{commit, trailer}], merged?, mergedBy?, mergedByBot?}",
		Responses:   append(append([]Response{{200, "the verdicts", provenance.Verdict{}}}, errs(400, 401, 403, 413)...), suspectErr),
	},
	{
		Method: "POST", Path: "/v1/packets", OperationID: "publishPacket", Auth: AuthBearer, MaxBody: MaxPacketBody,
		Summary: "An admin (CLEARANCE_ADMINS, or a delegate naming one) publishes an evidence packet the packet job wrote, as a " +
			"bundle (the packet directory as one JSON document). The core checks every file against the manifest, that the packet " +
			"was read from this chain (its head is the hash the core holds at that count), and keeps it. The packet's id is " +
			"the content's address (pk- and the first 32 hex digits of the SHA-256 of MANIFEST.json): the same packet again is the " +
			"same id and records nothing; a new one is one packet.publish record.",
		RequestNote: "packet.Bundle: {schema: clearance.packet-bundle/v1, files: {path: base64}} (`clearance packet publish` makes it)",
		Responses: append([]Response{{200, "the packet's id and digest, and whether it was new", PacketPublished{}}},
			errs(400, 401, 403, 404, 409, 413, 503)...),
		serve: func(s *Server) http.HandlerFunc { return s.publishPacket },
	},
	{
		Method: "POST", Path: "/v1/packets/{id}/deliveries", OperationID: "deliverPacket", Auth: AuthBearer, MaxBody: MaxDeliveryBody,
		Summary: "An admin opens a published packet to one registered assurance provider (a recipient) for a window, scoped to " +
			"parts of it (summary, evidence). The delivery is a packet.deliver record naming the person, the recipient, the scope and the " +
			"window; the answer carries the time-boxed credential the recipient presents to GET /v1/packets/{id}: once, never stored. " +
			"The subscriber hands it over; Clearance submits nothing to anyone.",
		Request:   DeliveryRequest{},
		Responses: append([]Response{{200, "the delivery and its credential", Delivery{}}}, errs(400, 401, 403, 404, 413, 503)...),
		serve:     func(s *Server) http.HandlerFunc { return s.deliverPacket },
	},
	{
		Method: "POST", Path: "/v1/packets/{id}/deliveries/{delivery}/revoke", OperationID: "revokeDelivery", Auth: AuthBearer, MaxBody: MaxRevokeBody,
		Summary: "An admin revokes a delivery: from the record on, every read of the packet and every sample under the delivery's credential is " +
			"refused PK-REVOKED (and the refusal is a record, capped per delivery per hour like every refusal), and a receipt for the delivery that was " +
			"not recorded yet is refused PK-REVOKED; receipts already recorded stay. A packet.revoke record, written before the answer; effective at " +
			"once in the process that took it and within one second plus a store read in any other replica (an unreadable state refuses the request, 503). " +
			"Revoking a revoked delivery is the same answer and records nothing. A revoked delivery is never un-revoked: open a new one. A recipient that already " +
			"downloaded the packet still has it.",
		Request:   RevokeRequest{},
		Responses: append([]Response{{200, "the revocation", DeliveryRevoked{}}}, errs(400, 401, 403, 404, 413, 503)...),
		serve:     func(s *Server) http.HandlerFunc { return s.revokeDelivery },
	},
	{
		Method: "POST", Path: "/v1/assurance/recipients/{recipient}/keys/{kid}/revoke", OperationID: "revokeRecipientKey", Auth: AuthBearer, MaxBody: MaxRevokeBody,
		Summary: "An admin revokes a key a recipient registered (CLEARANCE_PROVIDERS), as of a time (default now; a past time says it was " +
			"compromised since then; at most the clock-skew allowance ahead of the core's clock; never before the first delivery the core recorded to the " +
			"recipient (422); more than 24 hours back only with backdate: true, else 409 saying how many recorded receipts it would fail). An assurance.key.revoke " +
			"record carrying both as_of and the core's own time, written before the answer. From then a receipt signed with the key is " +
			"refused PK-KEY-REVOKED at submit; receipts already recorded stay recorded. The next packet carries the revocation beside the receipts the key signed, and " +
			"`clearance verify` fails a receipt the core recorded at or after the as-of time and prints the revocation on one recorded before it. Revoking a revoked key is the same " +
			"answer and records nothing; removing the key from the configuration does not undo it.",
		Request: RecipientKeyRevokeRequest{},
		Responses: append([]Response{{200, "the revocation", RecipientKeyRevoked{}}, {409, "an as_of more than 24 hours back without backdate: true; says how many recorded receipts it would fail", BackdateRefusal{}},
			{422, "an as_of before the first delivery the core recorded to the recipient", PacketError{}}}, errs(400, 401, 403, 404, 413, 503)...),
		serve: func(s *Server) http.HandlerFunc { return s.revokeRecipientKey },
	},
	{
		Method: "POST", Path: "/v1/keys/{kid}/revoke", OperationID: "revokeKey", Decides: true, Auth: AuthBearer, MaxBody: MaxRevokeBody,
		Summary: "An admin revokes a retired token signing key. A token.key.revoke record and the key's revoked flag commit together before the answer. " +
			"From then GET /v1/keys no longer lists the key (a verifier that does not find a kid refuses what it signed), no packet credential it signed " +
			"verifies (a bare 401: the check reads the key table on every request), and the core re-signs the clearance tokens and grant feeds it " +
			"signed with the key in use. The key in use is refused (409: rotate first). A revoked key is never used again: the core refuses to start with it. " +
			"A revoked key is revoked for verification statements too: it leaves GET /v1/statement-keys, a statement it signed verifies as failed (signing key " +
			"revoked; the issuer must reissue), and the answer lists the ids of the statements that stood so the admin can revoke and reissue them. Revoking a " +
			"revoked key is the same answer and records nothing.",
		Request:   RevokeRequest{},
		Responses: append([]Response{{200, "the revocation", TokenKeyRevoked{}}, {501, "hosted-recorder mode: the core signs no clearance token (code not-in-this-mode)", ErrorResponse{}}}, errs(400, 401, 403, 404, 409, 413, 503)...),
		serve:     func(s *Server) http.HandlerFunc { return s.revokeTokenKey },
	},
	{
		Method: "POST", Path: "/v1/statements", OperationID: "issueStatement", Decides: true, Auth: AuthBearer, MaxBody: MaxStatementBody,
		Summary: "An admin cuts a verification statement (P-3) from a published packet of the packet view: an immutable, signed summary " +
			"(period, scope as printed, policy version, counts by every coverage state, exceptions by class, observation health with its blind " +
			"windows, the verification result, the receipts attached, a questionnaire-mapping block; profile insurer adds the five insurer " +
			"figures) with no recipient-specific detail in it. The statement is a statement.issue record, written before the answer; the same " +
			"request again is the same statement (created false) and records nothing. supersedes names the statement this one corrects, which " +
			"then verifies as superseded. The public page is on the separate verify listener (CLEARANCE_VERIFY_LISTEN, off unless set).",
		Request:   StatementRequest{},
		Responses: append([]Response{{200, "the statement's id, state, digest and links", StatementIssued{}}}, errs(400, 401, 403, 404, 409, 413, 503)...),
		serve:     func(s *Server) http.HandlerFunc { return s.issueStatement },
	},
	{
		Method: "GET", Path: "/v1/statement-keys", OperationID: "statementKeys", Decides: true, Auth: AuthNone, MaxBody: DefaultMaxBody,
		Summary: "The keys verification statements (P-3) are checked with, a JWKS, public like /v1/keys and NOT the same set: GET /v1/keys is the " +
			"token keys, for the window a token can live; this is the key in use and every key that signed a statement that stands. No verifier " +
			"of a token, a packet credential, a feed or an attestation reads it. 503 while the statement index is cold or too old: never an empty set.",
		Responses: []Response{{200, "the statement verification keys", token.JWKS{}}, {503, "the statements are not read yet", ErrorResponse{}}},
		serve:     func(s *Server) http.HandlerFunc { return s.statementKeys },
	},
	{
		Method: "GET", Path: "/v1/statements", OperationID: "listStatements", Auth: AuthBearer, MaxBody: DefaultMaxBody,
		Summary: "An admin lists the statements signed by one signing key id, whatever their state: what retiring that key for compromise has to deal " +
			"with (revoke them and reissue them under a new key; docs/statement.md).",
		Query:     []QueryParam{{Name: "key", Description: "the signing key id (required)"}},
		Responses: append([]Response{{200, "the statements that key signed", StatementList{}}}, errs(400, 401, 403, 503)...),
		serve:     func(s *Server) http.HandlerFunc { return s.listStatements },
	},
	{
		Method: "POST", Path: "/v1/statements/{id}/revoke", OperationID: "revokeStatement", Auth: AuthBearer, MaxBody: MaxStatementBody,
		Summary: "An admin revokes a statement: from the next read it verifies as revoked on the public page and in its signed status. A " +
			"statement.revoke record, written before the answer; revoking a revoked statement is the same answer and records nothing. The " +
			"reason is recorded and never published.",
		Request:   StatementRevokeRequest{},
		Responses: append([]Response{{200, "the revocation", StatementRevoked{}}}, errs(400, 401, 403, 404, 413, 503)...),
		serve:     func(s *Server) http.HandlerFunc { return s.revokeStatement },
	},
	{
		Method: "GET", Path: "/v1/packets/{id}", OperationID: "getPacket", Auth: AuthCredential, MaxBody: DefaultMaxBody,
		Summary: "The recipient reads the packet (the bundle) under the credential its delivery returned, in the bearer header. " +
			"No Clearance account. The credential is checked for its signature (anything the core did not sign is a bare 401); " +
			"then every answer is a packet.fetch record, written before the answer: an allowed read before a byte is served, and a " +
			"refusal (PK-EXPIRED, PK-NOT-YET, PK-SCOPE for another packet or a part outside its scope, PK-REVOKED for a revoked delivery, PK-RECIPIENT, PK-GONE) with its rule. " +
			"A revocation state that cannot be read refuses the read (503).",
		Query: []QueryParam{{Name: "part", Description: "read one part of the packet (summary or evidence); it must be in the credential's scope"}},
		Responses: []Response{{200, "the bundle (cut to the credential's scope)", PacketBundle{}},
			{400, "an unknown query parameter or part", ErrorResponse{}},
			{401, "no credential, one the core did not issue, or an expired one (PK-EXPIRED)", PacketError{}},
			{403, "another packet, a part outside the scope, not yet good, or a recipient no longer registered", PacketError{}},
			{404, "the core does not hold the packet", PacketError{}},
			{429, "this delivery has been refused too often this hour (the refusals past the cap are not recorded)", PacketError{}},
			errs(503)[0]},
		serve: func(s *Server) http.HandlerFunc { return s.getPacket },
	},
	{
		Method: "GET", Path: "/v1/packets/{id}/sample", OperationID: "getPacketSample", Auth: AuthCredential, MaxBody: DefaultMaxBody,
		Summary: "The recipient draws a sample of the packet's cleared changes (P-2) under the same credential as GET /v1/packets/{id}, " +
			"which must carry both parts (summary and evidence). The sample is reproducible: the same packet, seed, n and stratify give " +
			"the same changes, and the response states the rule and the effective seed. Each sampled change comes with its clear record " +
			"and an inclusion proof against the packet's checkpoint; the population (every change of the packet, with why any is not " +
			"eligible, and the cleared changes excluded by reason) is printed with it, with its SHA-256. The seed is required: it is the " +
			"auditor's, because a default would be a function of the packet alone and so something its builder could grind for. The sampling is a packet.sample record written before the " +
			"answer; asking again for the same sample is served from that record and writes nothing. `clearance verify --sample` checks " +
			"the result offline. A refusal is a packet.sample record with its rule, as a refused read is.",
		Query: []QueryParam{
			{Name: "n", Description: "the sample size, 1 to 100 (default 25); at most the number of eligible changes", Integer: true},
			{Name: "seed", Description: "required: 1 to 64 letters, digits, dots, underscores or hyphens, chosen by the auditor after the packet's digest is fixed (there is no default seed)"},
			{Name: "stratify", Description: "none (uniform, the default) or tier-month (proportional by tier and the month of the change's first record)"}},
		Responses: []Response{{200, "the sample document (clearance.packet-sample/v1)", sampling.Document{}},
			{400, "an unknown, repeated, malformed or out-of-range query parameter, a missing seed, or n above the eligible changes", ErrorResponse{}},
			{413, "the encoded sample would be over the size the verifier reads", ErrorResponse{}},
			{401, "no credential, one the core did not issue, or an expired one (PK-EXPIRED)", PacketError{}},
			{403, "another packet, a credential without both parts, not yet good, or a recipient no longer registered", PacketError{}},
			{404, "the core does not hold the packet", PacketError{}},
			{409, "the packet stood on no witnessed checkpoint, so nothing in it has an inclusion proof", ErrorResponse{}},
			{429, "the delivery has been read, refused or sampled too often (the caps: reads per hour, refusals per hour, 20 distinct samples); nothing past a cap is recorded", PacketError{}},
			errs(503)[0]},
		serve: func(s *Server) http.HandlerFunc { return s.getSample },
	},
	{
		Method: "POST", Path: "/v1/packets/{id}/receipts", OperationID: "acceptReceipt", Auth: AuthRecipientKey, MaxBody: receipt.MaxEnvelopeBytes,
		Summary: "The recipient's acceptance receipt: a DSSE envelope (application/vnd.clearance.acceptance-receipt.v1+json) signed " +
			"with a key the recipient registered, naming the packet, the delivery, the engagement, the framework and mapping versions, " +
			"the checkpoint, the verdict (accepted, accepted-with-notes, questioned, rejected) and control notes keyed to the mapping's " +
			"rows. The signature is the authentication. The core checks the key, the delivery and that the receipt binds this packet's " +
			"digest, mappings and checkpoint, then records it (packet.receipt). A later packet carries it in its Acceptances section.",
		RequestNote: "a DSSE envelope: {payloadType, payload (base64 of the receipt), signatures: [{keyid, sig}]} (`clearance receipt sign` makes it)",
		Responses:   append([]Response{{200, "the record", ReceiptRecorded{}}}, errs(400, 403, 404, 413, 503)...),
		serve:       func(s *Server) http.HandlerFunc { return s.acceptReceipt },
	},
	{
		Method: "POST", Path: "/v1/github/webhook", OperationID: "githubWebhook", Decides: true, Auth: AuthSignature,
		MaxBody:     githubapp.MaxWebhookBody,
		Summary:     "The Clearance GitHub App's webhook: verified by its signature, queued, answered at once.",
		RequestNote: "a GitHub webhook payload (X-GitHub-Event names it)",
		Responses: []Response{
			{200, "ignored", WebhookAnswer{}}, {202, "queued", WebhookAnswer{}},
			{401, "a bad signature", WebhookAnswer{}}, {404, "this Clearance runs no GitHub App", ErrorResponse{}},
			{413, "the body is over the route's cap", ErrorResponse{}}, {500, "no webhook secret can be read", WebhookAnswer{}},
			{503, "busy: the queue is full, or the bodies being read at once are at their limit", WebhookAnswer{}},
		},
	},
	{
		Method: "POST", Path: hcprun.Path, OperationID: "hcpRunTask", Decides: true, Auth: AuthHCP,
		MaxBody: hcprun.MaxBody,
		Summary: "An HCP Terraform run task (G-TF-6): verified by its HMAC-SHA512 signature (X-TFC-Task-Signature), the " +
			"plan JSON is read with the run's access token, the plan is registered as a terraform-plan change, and the " +
			"run task's result is reported to HCP Terraform (running, then passed or failed). Answered 200 at once.",
		RequestNote: "an HCP Terraform run task payload, payload_version 1 (stage post_plan or pre_apply carries plan_json_api_url)",
		Responses: []Response{
			{200, "accepted (or verified: HCP Terraform's check of the URL)", RunTaskAnswer{}},
			{400, "a payload the adapter refuses, or a URL that is not on the configured HCP Terraform host", RunTaskAnswer{}},
			{401, "a bad signature, or an organization that is not configured", RunTaskAnswer{}},
			{404, "this Clearance runs no HCP Terraform run task", ErrorResponse{}},
			{413, "the body is over the route's cap", ErrorResponse{}},
			{503, "busy, or the HMAC key is unreadable: HCP Terraform retries", RunTaskAnswer{}},
		},
	},
}

// RunTaskAnswer is the run task route's body: {"result": "accepted" | "verified" | ..., "reason"?}.
type RunTaskAnswer = hcprun.Answer

// WebhookAnswer is the webhook's body: {"result": "queued" | "ignored" | ...}.
type WebhookAnswer struct {
	Result string `json:"result"`
}
