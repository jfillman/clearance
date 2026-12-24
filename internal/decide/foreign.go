package decide

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/pycompat"
)

// The foreign profile (ADR 0009): a gateway that keeps no session state asks for a decision with a plain AuthZEN 1.0
// request. The native profile (EvaluationRequest) is unchanged; this file is only the foreign request's shape, how
// the core reads it, and the vocabulary of what the profile does not evaluate and why it refuses.

// The two profiles a provider registration selects, and what a record of a foreign decision says.
const (
	ProfileNative  = "native"
	ProfileForeign = "foreign"
)

// ActionToolsCall is the MCP form of the tool-call action (a foreign gateway sends the MCP method as the action).
const ActionToolsCall = "tools/call"

// The MCP protocol methods the core decides under the foreign profile (GW-7, decision A-111 a): a closed list, not
// configurable, that follows the handshake-era MCP specification revisions 2025-06-18 and 2025-11-25 (modelcontextprotocol.io/specification). A
// gateway asks the core about them so that every call it forwards has a record; each is decided as tier 0, by the
// same rules as a tool call, so an operator can still deny one (a tripwire or an expression naming the method).
// Any other method that is not tools/call is refused unsupported-action. Revisit the list when the spec revision changes.
const (
	MethodInitialize    = "initialize"
	MethodPing          = "ping"
	MethodToolsList     = "tools/list"
	MethodNotifications = "notifications/" // any method that begins with this prefix
)

// ProtocolMethod says whether name is an MCP protocol method the core decides as tier 0 under the foreign profile.
func ProtocolMethod(name string) bool {
	switch name {
	case MethodInitialize, MethodPing, MethodToolsList:
		return true
	}
	return len(name) <= MaxProtocolMethod && notificationMethod.MatchString(name)
}

// notificationMethod is notifications/ and one or more "/"-separated segments of letters, digits, "_" and "-" (the shape
// of the spec's notifications/message, notifications/tools/list_changed, ...), at most 128 characters in all.
var notificationMethod = regexp.MustCompile(`^` + notificationPattern + `$`)

// notificationPattern is the shape of a notifications/* method (one or more /-separated segments).
const notificationPattern = `notifications/[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*`

// MaxProtocolMethod is the longest MCP protocol method the core decides (ProtocolMethod).
const MaxProtocolMethod = 128

// ProtocolMethodPattern is ProtocolMethod as a regular expression (ECMA-262 and RE2 read it alike), for the published
// request schema: the contract says in it which action names let a foreign request leave resource out.
const ProtocolMethodPattern = `^(initialize|ping|tools/list|` + notificationPattern + `)$`

// protocolSpec is the tool a protocol method is decided as: tier 0, no arguments, no cost. It is not registered, so it
// is in no tool list and a native session cannot call it.
func protocolSpec(name string) *ToolSpec {
	return &ToolSpec{Name: name, Tier: 0, Description: "MCP protocol method", Target: "none"}
}

// SkipReasonForeignProfile is why a session-state rule is not evaluated for a foreign caller.
const SkipReasonForeignProfile = "foreign-profile"

// OutcomeNotObserved is the record's outcome_state for a foreign decision: the gateway sees only the request, so the
// core never learns what the call did.
const OutcomeNotObserved = "not-observed"

// The reason codes of a foreign refusal (`context.reason` of the answer, and `reason` of the record). A refusal by a
// rule of the policy carries that rule's name as its reason.
const (
	ReasonUnparsable      = "unparsable-request"
	ReasonUnsupported     = "unsupported-action"
	ReasonSubjectNotAllow = "subject-not-permitted"
	ReasonUnknownAgent    = "unknown-agent"
	ReasonAmbiguousAgent  = "ambiguous-agent"
	ReasonArgsTruncated   = "args-truncated"
	ReasonApprovalNeeded  = "approval-required"
	ReasonNotRecorded     = "not-recorded"
)

// foreignSkipped are the core rules that read the state of a gateway's session: whose session it is (R001: the decision's
// session is made for the call, so the owner check would always pass), the session's expiry (R004), its breaker (R005)
// and its tool-call, GitHub and pull-request budgets (R009, R010, R011). A foreign call has no session of its own, so the
// core builds a synthetic one for it (server.foreignEvaluation) that none of them can fire on: they still run against
// it, and the record lists each as skipped (it says what the call could not be held to, not that the rule did not run).
var foreignSkipped = []string{"R001", "R004", "R005", "R009", "R010", "R011"}

// SkippedRule is a rule a decision did not evaluate, and why.
type SkippedRule struct {
	Rule   string `json:"rule"`
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// ForeignSkippedRules are the rules the foreign profile does not evaluate, in rule order, with their names from the
// policy given.
func ForeignSkippedRules(e interface{ Rules() []Rule }) []SkippedRule {
	names := map[string]string{}
	for _, r := range e.Rules() {
		names[r.ID] = r.Name
	}
	out := make([]SkippedRule, 0, len(foreignSkipped))
	for _, id := range foreignSkipped {
		out = append(out, SkippedRule{Rule: id, Name: names[id], Reason: SkipReasonForeignProfile})
	}
	return out
}

// ForeignRequest is a plain AuthZEN 1.0 access evaluation from a gateway. It is read leniently: a field the core does
// not know is ignored (a gateway's mapping sends what it has), and what the core needs it reads from
// action.properties or, for a gateway whose mapping puts it there, context.
type ForeignRequest struct {
	Subject  ForeignSubject `json:"subject" contract:"required"`
	Action   ForeignAction  `json:"action" contract:"required"`
	Resource ForeignEntity  `json:"resource"`
	Context  ForeignArgs    `json:"context"`

	// Args is the call's arguments (a JSON object, nil when the gateway sent none) and ArgsTruncated says the
	// gateway sent only part of them. Set by DecodeForeign.
	Args          json.RawMessage `json:"-"`
	ArgsTruncated bool            `json:"-"`

	// Gateway is context.gateway when it is a short string, else "". It is the gateway's own claim about who it is:
	// it is recorded (gateway_claimed) and never read by a rule. Set by DecodeForeign.
	Gateway string `json:"-"`
}

// MaxGatewayClaim is the longest context.gateway the core records; a longer one, or one that is not a plain string,
// is not recorded (the decision is unaffected: the field is evidence and feeds nothing).
const MaxGatewayClaim = 512

// ForeignSubject is the subject: a type, which the core does not need, and the agent's id, which it requires. The
// `contract` tags are what the published request schema (GW-8) says is required: DecodeForeign's own checks, in the
// contract, so TestForeignSchemaAgreesWithTheParser can hold the two together. A foreign request's members are all
// optional for the schema except those tagged, and every one that is not required may be null (encoding/json reads a
// null as absent).
type ForeignSubject struct {
	Type string `json:"type"`
	ID   string `json:"id" contract:"required,nonempty" maxbytes:"2048"`
}

// ForeignEntity is a resource: a type, which the core does not need, and an id (required unless the action is an MCP
// protocol method: the schema says so on the request, not here).
type ForeignEntity struct {
	Type string `json:"type"`
	ID   string `json:"id" maxbytes:"512"`
}

// ForeignAction is the action: its name, and optionally the call's arguments.
type ForeignAction struct {
	Name       string      `json:"name" contract:"required,nonempty"`
	Properties ForeignArgs `json:"properties"`
}

// ForeignArgs is where the arguments, and whether they are all there, may be sent.
type ForeignArgs struct {
	Args          json.RawMessage `json:"args" contract:"object"`
	ArgsTruncated *bool           `json:"args_truncated"`
	// Gateway is context.gateway: the identity of the calling gateway as it says it (only context carries it).
	Gateway json.RawMessage `json:"gateway"`
}

// ErrForeignUnparsable is the error of a request the core cannot read.
var ErrForeignUnparsable = errors.New("decide: the foreign request is not an AuthZEN access evaluation")

// DecodeForeign reads one foreign request, at most MaxRequestBytes. Every error is a refusal the caller answers as a
// deny (HTTP 200, decision false): the request is not trusted to be anything. With an error the request is nil, except
// when only resource.id is over its cap: then it is the request without that id, so that the refusal's record can say
// who asked.
func DecodeForeign(r io.Reader) (*ForeignRequest, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read: %v", ErrForeignUnparsable, err)
	}
	if len(data) > MaxRequestBytes {
		return nil, ErrTooLarge
	}
	req := &ForeignRequest{}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(req); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrForeignUnparsable, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data", ErrForeignUnparsable)
	}
	if req.Subject.ID == "" {
		return nil, fmt.Errorf("%w: subject.id is required", ErrForeignUnparsable)
	}
	if req.Action.Name == "" {
		return nil, fmt.Errorf("%w: action.name is required", ErrForeignUnparsable)
	}
	if req.Resource.ID == "" && !ProtocolMethod(req.Action.Name) {
		return nil, fmt.Errorf("%w: resource.id is required", ErrForeignUnparsable)
	}
	// An identifier over its cap: the error (an *evidence.IdentifierError) names the field and the length, never the value.
	if err := evidence.CheckIdentifier("subject.id", req.Subject.ID, MaxSubjectID); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrForeignUnparsable, err)
	}
	for _, a := range []ForeignArgs{req.Action.Properties, req.Context} {
		if len(a.Args) > 0 && string(a.Args) != "null" && req.Args == nil {
			req.Args = a.Args
		}
		if a.ArgsTruncated != nil && *a.ArgsTruncated {
			req.ArgsTruncated = true
		}
	}
	if _, err := parseArgs(req.Args); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrForeignUnparsable, err)
	}
	req.Gateway = gatewayClaim(req.Context.Gateway)
	if err := evidence.CheckIdentifier("resource.id", req.Resource.ID, MaxResourceID); err != nil {
		req.Resource.ID = "" // last, so that the rest of the request is known to be good and can be recorded
		return req, fmt.Errorf("%w: %w", ErrForeignUnparsable, err)
	}
	return req, nil
}

// IsProtocolMethod reports whether the action is an MCP protocol method the core decides (ProtocolMethod).
func (r *ForeignRequest) IsProtocolMethod() bool { return ProtocolMethod(r.Action.Name) }

// IsToolCall reports whether the action is a call of a tool: the MCP form or the native one.
func (r *ForeignRequest) IsToolCall() bool {
	return r.Action.Name == ActionToolsCall || r.Action.Name == ActionToolCall
}

var spiffeSA = regexp.MustCompile(`^spiffe://([^/\s]+)/ns/([a-z0-9-]+)/sa/([a-z0-9-]+)$`)

// ServiceAccountOf is the "<ns>/<sa>" a Kubernetes-form SPIFFE ID (spiffe://<trust-domain>/ns/<ns>/sa/<sa>) names,
// and whether id is of that form.
func ServiceAccountOf(id string) (string, bool) {
	m := spiffeSA.FindStringSubmatch(id)
	if m == nil {
		return "", false
	}
	return m[2] + "/" + m[3], true
}

// SPIFFEPrefix starts every SPIFFE ID.
const SPIFFEPrefix = "spiffe://"

// TrustDomainOf is the trust domain of a SPIFFE ID ("" when id is not one).
func TrustDomainOf(id string) string {
	rest, ok := strings.CutPrefix(id, SPIFFEPrefix)
	if !ok {
		return ""
	}
	td, _, _ := strings.Cut(rest, "/")
	return td
}

// CheckSubjectGlob holds a foreign provider's subjects glob to what bounds the identities it may assert. A glob for a
// SPIFFE ID begins with a literal spiffe://<trust-domain>/ with no wildcard in the trust domain, so a provider names the
// trust domains it speaks for and no other (fnmatch's * crosses /, so a looser glob would admit every identity, and an
// identity of another trust domain would resolve to a local service account). Any other glob begins with a literal that
// no SPIFFE ID begins with.
func CheckSubjectGlob(g string) error {
	const wild = "*?["
	if strings.HasPrefix(g, SPIFFEPrefix) {
		rest := g[len(SPIFFEPrefix):]
		td, _, found := strings.Cut(rest, "/")
		if td == "" || !found || strings.ContainsAny(td, wild) {
			return fmt.Errorf("%q: a SPIFFE glob begins with a literal spiffe://<trust-domain>/, no wildcard in the trust domain", g)
		}
		return nil
	}
	if g == "" || strings.ContainsAny(g[:1], wild) {
		return fmt.Errorf("%q: a glob begins with a literal, not a wildcard", g)
	}
	if i := strings.IndexAny(g, wild); i >= 0 && strings.HasPrefix(SPIFFEPrefix, g[:i]) {
		return fmt.Errorf("%q: its literal start %q is the start of a SPIFFE ID, so it could admit one of any trust domain", g, g[:i])
	}
	return nil
}

// NeedsArguments says whether a decision on the tool depends on the call's arguments, which a truncated body does not
// hold. An unregistered tool is the engine's to refuse; a registered one needs them unless it takes none.
func NeedsArguments(spec *ToolSpec) bool {
	return spec != nil && (len(spec.RequiredArgs) > 0 || spec.ReadsRepo || spec.WritesFiles || spec.Target != "none")
}

// A truncated body also hides the arguments from a bundle's expressions. An arg_check's `when`, a var and the app are
// CEL expressions over the call, and `args` is in scope for all three, so which tools they can apply to is not known
// without running them: ReadsArguments says whether any loaded bundle has one, and a truncated foreign call is then
// refused for every tool (fail closed).
func (e *engine) ReadsArguments() bool {
	for _, cb := range e.b.bundles {
		if len(cb.argChecks) > 0 || len(cb.vars) > 0 || cb.app != nil {
			return true
		}
	}
	return false
}

// WaitsOnPerson says whether the tool holds for a person's answer, which a gateway that keeps no state cannot wait
// for (ADR 0009 decision 5): such a call is refused as approval-required.
func WaitsOnPerson(tool string) bool { return tool == "human.request" }

// ArgsDigest is the digest a record carries for the call's arguments (canonical JSON, never stored), the same one the
// native profile's records carry. Arguments that are not a JSON object digest as an empty object.
func ArgsDigest(raw json.RawMessage) string {
	m, err := parseArgs(raw)
	if err != nil {
		return digest(pycompat.NewMap(0))
	}
	return digest(m)
}

// Time is how a record writes a decision's time: RFC 3339 UTC, to the second.
func Time(t time.Time) string { return iso(t) }

// gatewayClaim is the string in context.gateway, or "" when there is none, it is not a string, it is empty or longer
// than MaxGatewayClaim characters (runes, not bytes), the raw JSON is not valid UTF-8 (the decoder would repair it), or it holds a control character or invalid UTF-8.
func gatewayClaim(raw json.RawMessage) string {
	var v string
	if len(raw) == 0 || !utf8.Valid(raw) || json.Unmarshal(raw, &v) != nil || v == "" || utf8.RuneCountInString(v) > MaxGatewayClaim || !utf8.ValidString(v) {
		return ""
	}
	for _, c := range v {
		if unicode.IsControl(c) {
			return ""
		}
	}
	return v
}
