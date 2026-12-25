package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/decide"
	"github.com/jfillman/clearance/internal/definitions"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/profile"
	"github.com/jfillman/clearance/internal/store"
)

// The foreign profile of POST /access/v1/evaluation (ADR 0009, docs/core.md "The foreign profile"): a plain AuthZEN 1.0
// request from a provider registered with profile "foreign". The decision function is the native one; what differs is
// where its inputs come from (the agent's definition, the core's clock), what it does not evaluate (the rules that
// read a gateway's session) and that every refusal is a 200 with decision false.

// foreignVerified is what a foreign decision's record establishes itself. The principal is not in it: it is the
// identity the gateway asserted, so it is claimed, and the agent, resolved from a definition, is verified.
var foreignVerified = func() map[string]bool {
	m := union(decisionVerified, "profile", "skipped_rules", "outcome_state", "reason")
	delete(m, "principal")
	return m
}()

// foreignSession is the id of the session a foreign call is decided on. It is never recorded: the record has none.
const foreignSession = "foreign-profile"

// huge is a budget no foreign call can exhaust: the core budget rules (R009-R011) still run against the synthetic
// session of a foreign call, and this keeps them from firing.
const huge = int64(1) << 62

// foreignRefusal is a foreign refusal that no rule of the policy made.
type foreignRefusal struct {
	reason, message, hint string
}

func (s *Server) evaluateForeign(w http.ResponseWriter, r *http.Request, p authn.Principal, prov *Provider) {
	eng := s.opt.Engine.Snapshot() // one policy for the whole evaluation: the truncation guard must hold for the decision
	now := s.opt.Clock().UTC()
	fr, err := decide.DecodeForeign(r.Body)
	if err != nil {
		msg, hint := "the request is not an AuthZEN 1.0 access evaluation",
			"Send {subject: {type, id}, action: {name}, resource: {type, id}}; id and name are required."
		var long *evidence.IdentifierError
		switch {
		case errors.Is(err, decide.ErrTooLarge):
			msg = "the request is too large"
		case errors.As(err, &long): // the field and its length; the value is in no record, answer or log line
			msg, hint = long.Error(), "Send the identifier the agent or the tool is registered by."
		}
		if fr != nil { // only resource.id is over its cap: the record keeps the subject, and names no tool
			fr.Resource.ID = unparsableTool
		}
		s.foreignRefuse(w, r, eng, p, prov, fr, nil, now, foreignRefusal{decide.ReasonUnparsable, msg, hint})
		return
	}
	if fr.IsProtocolMethod() {
		fr.Resource.ID = fr.Action.Name // the record's tool is the method, on a refusal too
	}
	if !prov.mayAssert(fr.Subject.ID) {
		s.foreignRefuse(w, r, eng, p, prov, fr, nil, now, foreignRefusal{decide.ReasonSubjectNotAllow,
			"this provider may not assert that agent identity", "Register the identity under the provider's subjects."})
		return
	}
	def, code := s.resolveAgent(fr.Subject.ID)
	if def == nil {
		msg, hint := "no agent definition is known by that identity", "Name the identity in the definition's identity.subjects, or use the agent's SPIFFE ID."
		if code == decide.ReasonAmbiguousAgent {
			msg, hint = "more than one agent definition is known by that identity", "An identity names one agent: remove it from all but one definition."
		}
		s.foreignRefuse(w, r, eng, p, prov, fr, nil, now, foreignRefusal{code, msg, hint})
		return
	}
	protocol := fr.IsProtocolMethod()
	if !fr.IsToolCall() && !protocol {
		s.foreignRefuse(w, r, eng, p, prov, fr, def, now, foreignRefusal{decide.ReasonUnsupported,
			"the foreign profile decides " + decide.ActionToolsCall + " and " + decide.ActionToolCall + ", and the MCP methods initialize, ping, tools/list and notifications/*, only",
			"Send action.name " + decide.ActionToolsCall + " with the tool's name as resource.id."})
		return
	}

	if fr.ArgsTruncated && ((!protocol && decide.NeedsArguments(eng.Tool(fr.Resource.ID))) || eng.ReadsArguments()) {
		s.foreignRefuse(w, r, eng, p, prov, fr, def, now, foreignRefusal{decide.ReasonArgsTruncated,
			"the gateway sent only part of the call's arguments, and a rule needs them",
			"Raise the gateway's body limit for this route, or send the arguments whole."})
		return
	}
	req, err := foreignEvaluation(def, fr, now)
	if err != nil {
		s.foreignRefuse(w, r, eng, p, prov, fr, def, now, foreignRefusal{decide.ReasonUnknownAgent, "the agent's definition could not be read", ""})
		return
	}
	if s.afterForeignGuard != nil {
		s.afterForeignGuard()
	}
	decideFn := eng.Decide
	if protocol {
		decideFn = eng.DecideProtocol
	}
	resp := decideFn(r.Context(), req)
	if resp.Decision && !protocol && decide.WaitsOnPerson(req.Resource.ID) {
		resp.Decision = false
		resp.Context.Rule, resp.Context.Name = "", ""
		resp.Context.Message = "the call waits for a person's answer, which this gateway cannot hold it open for"
		resp.Context.Hint = "Ask the person through a surface that can wait; a call that needs a person is refused here."
	}
	reason := ""
	switch {
	case resp.Decision:
	case resp.Context.Rule == "":
		reason = decide.ReasonApprovalNeeded
	case resp.Context.Name != "":
		reason = resp.Context.Name
	default:
		reason = resp.Context.Rule
	}
	ev := eng.RecordFields(req, resp)
	ev["session"], ev["task_id"], ev["parent"] = nil, nil, nil
	s.foreignAnswer(w, r, eng, p, prov, ev, fr, now, reason, resp)
}

// unparsableTool is the record's tool when the request names none the core will write.
const unparsableTool = "foreign.unparsable"

// foreignRefuse answers and records a refusal the foreign profile made before the policy ran.
func (s *Server) foreignRefuse(w http.ResponseWriter, r *http.Request, eng decide.Snapshot, p authn.Principal, prov *Provider, fr *decide.ForeignRequest,
	def *profile.AgentDefinition, now time.Time, ref foreignRefusal) {
	tool, principal, agent := unparsableTool, any(nil), any(nil)
	var args json.RawMessage
	if fr != nil {
		tool, principal, args = fr.Resource.ID, fr.Subject.ID, fr.Args
	}
	if def != nil {
		agent = def.Name
	}
	ev := store.Event{"ts": decide.Time(now), "session": nil, "task_id": nil, "parent": nil, "principal": principal,
		"agent": agent, "tool": tool, "tier": nil, "decision": "deny", "rule": nil, "target": nil,
		"args_sha256": decide.ArgsDigest(args), "result": ref.message}
	resp := &decide.EvaluationResponse{Context: decide.DecisionContext{Message: ref.message, Hint: ref.hint,
		Policy: eng.Policy()}}
	s.foreignAnswer(w, r, eng, p, prov, ev, fr, now, ref.reason, resp)
}

// foreignAnswer completes the record of a foreign decision, appends it, and answers 200. A decision that cannot be
// recorded is a deny: no decision without a record.
func (s *Server) foreignAnswer(w http.ResponseWriter, r *http.Request, eng decide.Snapshot, p authn.Principal, prov *Provider, ev store.Event,
	fr *decide.ForeignRequest, now time.Time, reason string, resp *decide.EvaluationResponse) {
	ev["caller"] = callerField(prov, p)
	ev["policy"] = policyField(resp.Context.Policy)
	ev["profile"] = decide.ProfileForeign
	skipped := decide.ForeignSkippedRules(eng)
	rules := make([]any, len(skipped))
	for i, k := range skipped {
		rules[i] = map[string]any{"rule": k.Rule, "name": k.Name, "reason": k.Reason}
	}
	ev["skipped_rules"] = rules
	ev["outcome_state"] = decide.OutcomeNotObserved
	if fr != nil {
		ev["args_complete"] = !fr.ArgsTruncated
		if fr.Gateway != "" {
			ev["gateway_claimed"] = fr.Gateway // the gateway's own claim: claimed, read by no rule
		}
	}
	if reason != "" {
		ev["reason"] = reason
	}
	resp.Context.Spend = decide.Spend{} // there is no session to apply it to
	resp.Context.Reason = reason
	out := EvaluationResult{Decision: resp.Decision, Context: resp.Context}
	corr := s.correlate(r, prov)
	corr.fields(ev)
	out.TraceID = corr.TraceID
	var rec store.Record
	err := s.opt.Store.Atomic(r.Context(), func(tx store.Tx) error {
		var err error
		rec, err = tx.Append(r.Context(), ev, s.coreWriter(foreignVerified))
		return err
	})
	if err != nil {
		s.log.ErrorContext(r.Context(), "foreign evaluation: recording the decision failed", "error", err.Error())
		out = EvaluationResult{Context: decide.DecisionContext{Reason: decide.ReasonNotRecorded,
			Message: "the decision could not be recorded, so it is a deny", Policy: resp.Context.Policy}}
		writeJSON(w, http.StatusOK, out)
		return
	}
	ref := refOf(rec)
	id := seqString(ref.Seq)
	out.DecisionID, out.Record = &id, &ref
	writeJSON(w, http.StatusOK, out)
}

// resolveAgent is the agent definition the identity names (ADR 0009 decision 3): the Kubernetes-form SPIFFE ID of its
// service account, or an exact entry of its identity.subjects. Nil with a reason when none, or more than one, matches.
func (s *Server) resolveAgent(id string) (*profile.AgentDefinition, string) {
	reg := s.registry()
	if reg == nil {
		return nil, decide.ReasonUnknownAgent
	}
	sa, isSA := decide.ServiceAccountOf(id)
	var match []definitions.Definition
	for _, d := range reg.All() {
		if (isSA && d.ServiceAccount == sa) || slices.Contains(d.Subjects, id) {
			match = append(match, d)
		}
	}
	switch len(match) {
	case 0:
		return nil, decide.ReasonUnknownAgent
	case 1:
		def, err := profile.Parse(match[0].Raw)
		if err != nil {
			return nil, decide.ReasonUnknownAgent
		}
		return &def, ""
	}
	return nil, decide.ReasonAmbiguousAgent
}

func marshalProfile(p map[string]any) (json.RawMessage, error) {
	if p == nil {
		return nil, nil
	}
	return json.Marshal(p)
}

func (s *Server) registry() *definitions.Registry {
	if s.opt.Definitions == nil {
		return nil
	}
	return s.opt.Definitions.Registry
}

var tierNames = [...]string{"T0", "T1", "T2", "T3"}

// foreignEvaluation is the native evaluation a foreign call is decided as: the agent's kind and tier from its
// definition, the core's clock, and a synthetic session: the definition's tier ceiling, tools, models, network and compute, with unreachable budgets
// and an expiry a day away. The session-state rules (decide.ForeignSkippedRules) read it and cannot fire on it.
func foreignEvaluation(d *profile.AgentDefinition, fr *decide.ForeignRequest, now time.Time) (*decide.EvaluationRequest, error) {
	profileRaw, err := marshalProfile(d.RawProfile)
	if err != nil {
		return nil, err
	}
	nn := func(s []string) []string {
		if s == nil {
			return []string{}
		}
		return s
	}
	l := d.Limits
	tools, models := nn(l.Tools), nn(l.Models)
	limits := decide.Limits{TierCeiling: tierNames[l.TierCeiling], TTLMinutes: decide.I(huge), ToolCalls: decide.I(huge),
		GithubCalls: decide.I(huge), OpenPRs: decide.I(huge), ModelTokens: decide.I(huge), Children: decide.I(huge),
		Tools: tools, Models: models, Network: l.Network.Label(), Compute: l.Compute.String()}
	kind := "workload"
	if d.IdentityType == "delegated" {
		kind = "user"
	}
	return &decide.EvaluationRequest{
		Subject: decide.Subject{Type: "principal", ID: fr.Subject.ID,
			Properties: decide.SubjectProperties{Kind: kind, TierCeiling: l.TierCeiling}},
		Action:   decide.Action{Name: decide.ActionToolCall, Properties: decide.ActionProperties{Args: fr.Args}},
		Resource: decide.Resource{Type: decide.ResourceTool, ID: fr.Resource.ID},
		Context: decide.Context{Now: now, SessionID: foreignSession,
			Session: &decide.SessionState{ID: foreignSession, Principal: fr.Subject.ID, Agent: d.Name, Limits: limits,
				ExpiresAt: now.Add(24 * time.Hour)},
			Scope: &decide.Scope{AgentKind: d.Kind, DenyPaths: nn(d.DenyPaths), ReposAllow: nn(d.ReposAllow),
				APIAllow: nn(d.APIAllow), FieldDeny: nn(d.FieldDeny), FieldAllow: nn(d.FieldAllow), Profile: profileRaw}},
	}, nil
}

// AuthzenConfiguration is the AuthZEN 1.0 PDP metadata (GET /.well-known/authzen-configuration).
type AuthzenConfiguration struct {
	PolicyDecisionPoint      string `json:"policy_decision_point"`
	AccessEvaluationEndpoint string `json:"access_evaluation_endpoint"`
}

// authzenConfiguration serves the metadata a gateway finds the PDP by. It answers without authentication and names the
// configured public base URL (CLEARANCE_AUTHZEN_PUBLIC_URL) and nothing from the request: unset, there is no document (404),
// because the core cannot know the address a gateway reaches it by. It records nothing and decides nothing.
func (s *Server) authzenConfiguration(w http.ResponseWriter, r *http.Request) {
	base := s.opt.AuthzenPublicURL
	if base == "" {
		writeError(w, http.StatusNotFound, "CLEARANCE_AUTHZEN_PUBLIC_URL is not set: the core serves no AuthZEN metadata")
		return
	}
	writeJSON(w, http.StatusOK, AuthzenConfiguration{PolicyDecisionPoint: base,
		AccessEvaluationEndpoint: base + "/access/v1/evaluation"})
}
