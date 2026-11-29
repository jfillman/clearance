package syncverify

import (
	"fmt"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
)

// KindAuditEvent is the one kind the entries route takes: a generic event about the instance, recorded by a
// registered provider. Every field is claimed. It cannot write a decision, a clearance, an exception or an
// observation: those stay on the routes that decide them.
const KindAuditEvent = evidence.KindAuditEvent

// Entry is one entry of an entries batch, as a receiver decodes it one at a time.
type Entry struct {
	Key    string         // opaque idempotency key, 1 to 200 printable ASCII characters
	Kind   string         // KindAuditEvent
	TS     string         // the sender's time (RFC 3339 UTC), kept as a claimed field, never as the record's ts
	Record map[string]any // the kind's fields, as canon.Parse gives them
}

var (
	entryKey    = regexp.MustCompile(`^[\x21-\x7e]{1,200}$`)
	auditAction = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)*$`)
	detailKey   = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	// AuditResults are the values of an audit.event's result.
	AuditResults = []string{"ok", "refused", "failed"}
)

// Limits of an audit.event's fields, beyond MaxFieldText: an action's 128 characters, an actor's or a target's
// type and id, a detail's 16 keys and their values.
const (
	maxAuditAction = 128
	maxAuditIdent  = 128
	maxDetailKeys  = 16
	maxDetailValue = 512
)

// CheckEntry holds an entry to the entries route's contract (docs/sync.md): a key of the allowed form, the one
// allowed kind, a sender time that is RFC 3339 UTC, a record within lim.MaxEntryBytes canonical whose fields are
// exactly an audit.event's. A refusal names the entry's index and the field, never its content; the code is
// CodeKindNotAllowed for any other kind and CodeInvalidEntry for the rest.
func CheckEntry(index int, e Entry, lim Limits) *Failure {
	lim = lim.Defaulted()
	bad := func(format string, a ...any) *Failure { return fail(index, -1, CodeInvalidEntry, false, format, a...) }
	if e.Kind != KindAuditEvent {
		return fail(index, -1, CodeKindNotAllowed, false, "the entries route takes %s records only", KindAuditEvent)
	}
	if !entryKey.MatchString(e.Key) {
		return bad("key is 1 to %d printable ASCII characters with no whitespace", MaxKeyLength)
	}
	if t, err := time.Parse(time.RFC3339, e.TS); err != nil || t.Location() != time.UTC || e.TS[len(e.TS)-1] != 'Z' {
		return bad("ts is an RFC 3339 UTC time")
	}
	c, err := canon.Canonical(e.Record)
	if err != nil || e.Record == nil {
		return bad("the record is not canonicalizable JSON")
	}
	if len(c) > lim.MaxEntryBytes {
		return bad("the record is over %d bytes", lim.MaxEntryBytes)
	}
	return checkAuditEvent(index, e.Record)
}

// ParseEntry decodes one item of an entries batch as the receiver does, on its own, so a bad item is an entry-level
// invalid-entry at its index and never a batch-wide refusal: a null or a non-object, an unknown entry field or a
// wrong type is refused here, and the rest is CheckEntry's.
func ParseEntry(index int, raw []byte, lim Limits) (Entry, *Failure) {
	bad := func(format string, a ...any) (Entry, *Failure) {
		return Entry{}, fail(index, -1, CodeInvalidEntry, false, format, a...)
	}
	v, err := canon.Parse(raw)
	if err != nil {
		return bad("the entry is not JSON the chain can hold")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return bad("an entry is a JSON object")
	}
	var e Entry
	for k, x := range m {
		switch k {
		case "key", "kind", "ts":
			s, ok := x.(string)
			if !ok {
				return bad("%s is a string", k)
			}
			switch k {
			case "key":
				e.Key = s
			case "kind":
				e.Kind = s
			default:
				e.TS = s
			}
		case "record":
			r, ok := x.(map[string]any)
			if !ok {
				return bad("record is an object")
			}
			e.Record = r
		default:
			return bad("the entry has a field an entry does not: %s", boundedName(k))
		}
	}
	if f := CheckEntry(index, e, lim); f != nil {
		return Entry{}, f
	}
	return e, nil
}

func checkAuditEvent(index int, r map[string]any) *Failure {
	bad := func(format string, a ...any) *Failure { return fail(index, -1, CodeInvalidEntry, false, format, a...) }
	for k := range r {
		switch k {
		case "action", "actor", "target", "before_sha256", "after_sha256", "result", "detail", "occurred_at":
		default:
			return bad("the record has a field an audit.event does not: %s", boundedName(k))
		}
	}
	act, ok := r["action"].(string)
	if !ok || utf8.RuneCountInString(act) > maxAuditAction || !auditAction.MatchString(act) {
		return bad("action is a dotted lowercase name of at most %d characters", maxAuditAction)
	}
	if err := checkIdent(r["actor"], true); err != nil {
		return bad("actor %v", err)
	}
	if v, present := r["target"]; present { // omitted is allowed; an explicit null is not
		if err := checkIdent(v, true); err != nil {
			return bad("target %v", err)
		}
	}
	for _, k := range []string{"before_sha256", "after_sha256"} {
		if v, present := r[k]; present {
			if s, ok := v.(string); !ok || !IsHash(s) {
				return bad("%s is a lowercase hex SHA-256", k)
			}
		}
	}
	if res, ok := r["result"].(string); !ok || !in(AuditResults, res) {
		return bad("result is one of %v", AuditResults)
	}
	if v, present := r["occurred_at"]; present {
		s, ok := v.(string)
		if !ok {
			return bad("occurred_at is an RFC 3339 UTC time")
		}
		if t, err := time.Parse(time.RFC3339, s); err != nil || t.Location() != time.UTC || s[len(s)-1] != 'Z' {
			return bad("occurred_at is an RFC 3339 UTC time")
		}
	}
	if v, present := r["detail"]; present {
		d, ok := v.(map[string]any)
		if !ok || len(d) > maxDetailKeys {
			return bad("detail is a flat map of at most %d keys", maxDetailKeys)
		}
		for k, x := range d {
			s, ok := x.(string)
			if !detailKey.MatchString(k) || !ok || len(s) > maxDetailValue || !text(s) {
				return bad("detail is a flat map of short strings under lowercase keys")
			}
		}
	}
	return nil
}

// checkIdent holds an actor or a target to {type, id}: two short non-empty strings and nothing else.
func checkIdent(v any, required bool) error {
	if v == nil {
		if required {
			return fmt.Errorf("is required")
		}
		return nil
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) != 2 {
		return fmt.Errorf("is {type, id}")
	}
	for _, k := range []string{"type", "id"} {
		s, ok := m[k].(string)
		if !ok || s == "" || utf8.RuneCountInString(s) > maxAuditIdent || !text(s) {
			return fmt.Errorf("is {type, id}: two strings of 1 to %d characters", maxAuditIdent)
		}
	}
	return nil
}

// text is a string the chain can hold and a person can read: UTF-8, no NUL, at most MaxFieldText bytes.
func text(s string) bool {
	if len(s) > MaxFieldText || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == 0 {
			return false
		}
	}
	return true
}

func in(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// boundedName is a field name cut to a length an error can carry.
func boundedName(s string) string {
	if len(s) > 32 {
		s = s[:32]
	}
	return fmt.Sprintf("%q", s)
}
