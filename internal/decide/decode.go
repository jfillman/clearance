package decide

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/pycompat"
)

// MaxRequestBytes caps an evaluation request. The largest legitimate one is an airframe.validate call (20
// documents of 256 KiB) or an over-size artifact.put the policy must see to deny (R019 is over 1 MiB).
const MaxRequestBytes = 8 << 20

// MaxVia caps session.open's via (a delegate's principal id).
const MaxVia = 256

// The longest identifiers a request may carry, in UTF-8 bytes (evidence.MaxNameID and the two beside it: the record of
// the decision is held to the same). A longer one is refused, never shortened: a cut name could be another's name.
const (
	MaxResourceID = evidence.MaxNameID      // resource.id, and every other name of a tool, a model or an agent
	MaxSubjectID  = evidence.MaxPrincipalID // subject.id, and every other principal id
	MaxSessionID  = evidence.MaxSessionID   // a session id or a task id
	MaxHoldReason = 4096                    // context.hold.reason, which R024's message, so its record, quotes
)

// ErrTooLarge is returned for a request over MaxRequestBytes.
var ErrTooLarge = errors.New("decide: evaluation request is too large")

// parsed is a request's decoded arguments.
type parsed struct {
	done bool
	m    *pycompat.Map
	err  error
}

// DecodeEvaluation reads one evaluation request: at most MaxRequestBytes, strictly (an unknown field, a second
// value, or a wrong type is an error), then validated. Every error is the caller's (HTTP 400).
func DecodeEvaluation(r io.Reader) (*EvaluationRequest, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("decide: read: %w", err)
	}
	if len(data) > MaxRequestBytes {
		return nil, ErrTooLarge
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	req := &EvaluationRequest{}
	if err := dec.Decode(req); err != nil {
		return nil, fmt.Errorf("decide: decode: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("decide: trailing data after the request")
	}
	if err := req.validate(); err != nil {
		return nil, err
	}
	m, err := parseArgs(req.Action.Properties.Args)
	if err != nil {
		return nil, err
	}
	req.args = parsed{done: true, m: m}
	return req, nil
}

func parseArgs(raw json.RawMessage) (*pycompat.Map, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return pycompat.NewMap(0), nil
	}
	v, err := pycompat.DecodeJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("decide: args: %w", err)
	}
	m, ok := v.(*pycompat.Map)
	if !ok {
		return nil, errors.New("decide: args must be a JSON object")
	}
	return m, nil
}

// argsMap is the request's arguments, decoded (once by DecodeEvaluation, or here for a request built in Go).
func (r *EvaluationRequest) argsMap() (*pycompat.Map, error) {
	if r.args.done {
		return r.args.m, r.args.err
	}
	m, err := parseArgs(r.Action.Properties.Args)
	if err != nil {
		return nil, &EvalError{Class: ErrClassValue, Err: err}
	}
	return m, nil
}

var (
	networks = map[string]int{"none": 0, "clearance": 1, "clearance+model": 2, "allowlist": 3}
	computes = map[string]int{"small": 0, "medium": 1, "large": 2, "gpu": 3}
)

func (l *Limits) validate() error {
	if _, ok := tierOf(l.TierCeiling); !ok {
		return fmt.Errorf("limits: bad tier_ceiling %q", l.TierCeiling)
	}
	if _, ok := networks[l.Network]; !ok {
		return fmt.Errorf("limits: bad network %q", l.Network)
	}
	if _, ok := computes[l.Compute]; !ok {
		return fmt.Errorf("limits: bad compute %q", l.Compute)
	}
	return nil
}

func (s *SessionState) validate() error {
	if s.ID == "" || s.Principal == "" || s.ExpiresAt.IsZero() {
		return errors.New("session: id, principal and expires_at are required")
	}
	return s.Limits.validate()
}

// checkIdentifiers holds every identifier that a decision's record or grant can carry to its cap, and a hold's reason. The error is an
// *evidence.IdentifierError: the field and the length, never the value.
func (r *EvaluationRequest) checkIdentifiers() error {
	type id struct {
		field, v string
		max      int
	}
	c, p := &r.Context, &r.Action.Properties
	ids := []id{{"subject.id", r.Subject.ID, MaxSubjectID}, {"resource.id", r.Resource.ID, MaxResourceID},
		{"action.properties.task_id", p.TaskID, MaxSessionID}, {"context.session_id", c.SessionID, MaxSessionID},
		{"context.new_session_id", c.NewSessionID, MaxSessionID}}
	for _, x := range []struct {
		at string
		s  *SessionState
	}{{"context.session", c.Session}, {"context.live", c.Live}} {
		if x.s == nil {
			continue
		}
		ids = append(ids, id{x.at + ".id", x.s.ID, MaxSessionID}, id{x.at + ".task_id", x.s.TaskID, MaxSessionID},
			id{x.at + ".principal", x.s.Principal, MaxSubjectID}, id{x.at + ".agent", x.s.Agent, MaxResourceID})
		if x.s.ParentID != nil {
			ids = append(ids, id{x.at + ".parent_id", *x.s.ParentID, MaxSessionID})
		}
	}
	if a := c.Agent; a != nil {
		ids = append(ids, id{"context.agent.name", a.Name, MaxResourceID})
		if a.ServiceAccount != nil {
			ids = append(ids, id{"context.agent.service_account", *a.ServiceAccount, MaxSubjectID})
		}
	}
	if h := c.Hold; h != nil {
		ids = append(ids, id{"context.hold.by", h.By, MaxSubjectID}, id{"context.hold.reason", h.Reason, MaxHoldReason})
	}
	for _, x := range ids {
		if err := evidence.CheckIdentifier(x.field, x.v, x.max); err != nil {
			return fmt.Errorf("decide: %w", err)
		}
	}
	// A session opened with no task id gets one made from its own id, which can be longer than that id. The task id is
	// in every later request of the session, so it must be within the cap too.
	if r.Action.Name == ActionSessionOpen && p.TaskID == "" {
		if over := len(defaultTaskID(c.NewSessionID)) - MaxSessionID; over > 0 {
			return fmt.Errorf("decide: %w", &evidence.IdentifierError{Field: "context.new_session_id",
				Length: len(c.NewSessionID), Max: len(c.NewSessionID) - over})
		}
	}
	return nil
}

// validate checks what strict decoding cannot: the action, resource and subject agree, and the state an action
// reads is there.
func (r *EvaluationRequest) validate() error {
	if err := r.checkIdentifiers(); err != nil { // first, so that no other refusal can quote one
		return err
	}
	if r.Subject.Type != "principal" || r.Subject.ID == "" {
		return errors.New("decide: subject must be a principal with an id")
	}
	if k := r.Subject.Properties.Kind; k != "user" && k != "workload" {
		return fmt.Errorf("decide: subject kind %q", k)
	}
	if t := r.Subject.Properties.TierCeiling; t < 0 || t > 3 {
		return errors.New("decide: subject tier_ceiling must be 0-3")
	}
	if r.Context.Now.IsZero() {
		return errors.New("decide: context.now is required")
	}
	want := map[string]string{ActionToolCall: ResourceTool, ActionSessionSpawn: ResourceTool,
		ActionModelCall: ResourceModel, ActionSessionOpen: ResourceAgent}[r.Action.Name]
	if want == "" {
		return fmt.Errorf("decide: unknown action %q", r.Action.Name)
	}
	if r.Resource.Type != want || r.Resource.ID == "" {
		return fmt.Errorf("decide: %s needs a %s resource", r.Action.Name, want)
	}
	if r.Action.Name == ActionSessionSpawn && r.Resource.ID != "run.spawn" {
		return errors.New("decide: session.spawn is a run.spawn call")
	}
	if r.Action.Name == ActionModelCall && r.Action.Properties.EstTokens == nil {
		return errors.New("decide: model.call needs est_tokens")
	}
	for _, s := range []*SessionState{r.Context.Session, r.Context.Live} {
		if s != nil {
			if err := s.validate(); err != nil {
				return fmt.Errorf("decide: %w", err)
			}
		}
	}
	if a := r.Context.Agent; a != nil {
		if err := a.Limits.validate(); err != nil {
			return fmt.Errorf("decide: agent: %w", err)
		}
	}
	if p := r.Action.Properties; p.Run || p.Via != "" {
		switch {
		case r.Action.Name != ActionSessionOpen:
			return errors.New("decide: run and via are session.open properties")
		case !p.Run:
			return errors.New("decide: via names the delegate of a person's run: it needs run")
		case p.Trigger != "":
			return errors.New("decide: a person's run (run) is not a triggered open")
		case len(p.Limits) > 0 && string(p.Limits) != "null":
			return errors.New("decide: a person's run (run) asks for no limits: it runs within the definition's")
		case len(p.Via) > MaxVia || !utf8.ValidString(p.Via) || strings.ContainsFunc(p.Via, unicode.IsControl):
			return fmt.Errorf("decide: via is a principal id of at most %d bytes", MaxVia)
		}
	}
	if r.Action.Name == ActionSessionSpawn && r.Context.Session != nil && r.Context.NewSessionID == "" {
		return errors.New("decide: session.spawn needs new_session_id")
	}
	return nil
}
