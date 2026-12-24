package evidence

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// The longest identifiers a new runtime decision record may carry, in UTF-8 bytes. The decoders of
// POST /access/v1/evaluation refuse a longer one before anything is decided (internal/decide); Seal holds a decision to
// them again. They bound new decisions only: Verifier, Project and every reader take a record of any length, because a
// chain may hold decisions made before the caps.
const (
	// MaxNameID is the longest name of a tool, a model or an agent.
	MaxNameID = 512
	// MaxPrincipalID is the longest principal id: the longest SPIFFE ID an implementation must support.
	MaxPrincipalID = 2048
	// MaxSessionID is the longest session or task id. Both are index keys in store/pg, and a btree entry holds about
	// 2700 bytes.
	MaxSessionID = 256
	// MaxResult is the longest message of a decision, so the longest result of a refusal's record. A message quotes what
	// it refuses, so its length is the caller's.
	MaxResult = 8192
)

const cutMark = " [cut: the message was longer than 8192 bytes]"

// CutResult is m as an answer and a record hold it: m itself up to MaxResult bytes, else cut on a character boundary,
// marked, and valid UTF-8. The engine passes every message of a decision through it (internal/decide), and the gate
// every message of a refusal (internal/gate).
func CutResult(m string) string {
	if len(m) <= MaxResult {
		return m
	}
	return cut(m, MaxResult-len(cutMark))
}

// cut is m up to n bytes, on a character boundary and valid UTF-8, with the mark after it.
func cut(m string, n int) string {
	m = strings.ToValidUTF8(m, "\uFFFD")
	if n < len(m) {
		for n > 0 && !utf8.RuneStart(m[n]) {
			n--
		}
		m = m[:n]
	}
	return m + cutMark
}

// CutResults is list as a record holds it, bounded as a whole: the list itself while its entries are at most MaxResult
// bytes together. Else the entries are kept whole while they fit beside the mark, the next one is cut to what is left and
// marked (the mark alone when nothing is left), and the rest are dropped.
func CutResults(list []string) []string {
	total := 0
	for _, s := range list {
		total += len(s)
	}
	if total <= MaxResult {
		return list
	}
	room := MaxResult - len(cutMark)
	var out []string
	for _, s := range list {
		if len(s) > room {
			return append(out, cut(s, room))
		}
		room -= len(s)
		out = append(out, s)
	}
	return out // not reached: the entries are over MaxResult together, so one of them does not fit
}

// IdentifierError is an identifier over its cap. It names the field and the length and never the value, so it can be
// answered, logged and recorded.
type IdentifierError struct {
	Field       string
	Length, Max int // UTF-8 bytes
}

func (e *IdentifierError) Error() string {
	return fmt.Sprintf("%s is %d bytes long, and at most %d are accepted", e.Field, e.Length, e.Max)
}

// CheckIdentifier is an *IdentifierError when v is over max bytes.
func CheckIdentifier(field, v string, max int) error {
	if len(v) > max {
		return &IdentifierError{Field: field, Length: len(v), Max: max}
	}
	return nil
}

// decisionIdentifiers are the identifiers of a runtime decision record, and its result, with their caps.
var decisionIdentifiers = []struct {
	field string
	max   int
}{{"tool", MaxNameID}, {"agent", MaxNameID}, {"principal", MaxPrincipalID}, {"session", MaxSessionID},
	{"task_id", MaxSessionID}, {"parent", MaxSessionID}, {"result", MaxResult}}

// checkDecision holds a runtime decision to those caps. A runtime decision is a record at the runtime boundary
// that names the policy that decided it and is not an outcome: only an evaluation writes one, and an evaluation whose
// record is refused is not answered as an allow.
//
// Outcomes and provenance verdicts are left out on purpose: they copy the identifiers of an earlier record, which may be
// older than the caps, and by then the thing they record has happened, so refusing one would lose the evidence. So is
// every other record: the route that takes a new identifier caps it, and Seal does not.
func checkDecision(event map[string]any, boundary any) error {
	if boundary != "runtime" || event["policy"] == nil || event["outcome_of"] != nil {
		return nil
	}
	for _, id := range decisionIdentifiers {
		v, _ := event[id.field].(string)
		if err := CheckIdentifier(id.field, v, id.max); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	}
	if event["tool"] == "model.call" { // its target is the model's name
		v, _ := event["target"].(string)
		if err := CheckIdentifier("target", v, MaxNameID); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	}
	return nil
}
