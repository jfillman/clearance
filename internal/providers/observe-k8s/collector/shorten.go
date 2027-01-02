package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jfillman/clearance/client"
)

// One event the core refuses must not hold the ones behind it, and must not be missing from the evidence either. So
// nothing that a user of the cluster chose can make a record the core refuses for good:
//
//  1. Each text is made to fit before the record is posted (fit): a cut one says its length and hash.
//  2. A refusal of the record all the same (a 400, or a 413 for its size): the objects' content is left out, and their hashes stay (withoutContent).
//  3. Refused again: a record that holds nothing from the event but its id, time and outcome (minimal).
//
// A refusal of the last one is not about the event: a name in the collector's own configuration, or the core, is wrong.
// The collector then waits, as it does for any other answer, and the records-posting check says so.

// The limits of the core (internal/observe.Check) that a text from an event can pass.
const (
	maxName  = 1024 // resource.*, actor.subject, actor.chain, actor.client
	maxShort = 256  // action.api, correlation.*
	maxAttrs = 48 << 10
	maxGroup = 100 // groups kept when all of them are over maxAttrs
)

// clean is s as the core takes it, but for its length: valid UTF-8 with no NUL.
func clean(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
}

// fit is s as the core takes it: clean, at most max bytes. A cut text ends with its whole length and hash, so two long
// names that start alike stay two names.
func fit(s string, max int) string {
	t := clean(s)
	if len(t) <= max {
		return t
	}
	sum := sha256.Sum256([]byte(s))
	mark := fmt.Sprintf("...[cut: %d bytes, sha256 %s]", len(s), hex.EncodeToString(sum[:]))
	if len(mark) >= max {
		return cut(t, max)
	}
	return cut(t, max-len(mark)) + mark
}

// fitGroups is the actor's groups, each made to fit; when they are more than the core takes, the first of them
// (at most maxGroup) and how many there were.
func fitGroups(gs []string) []string {
	out := make([]string, 0, len(gs))
	for _, g := range gs {
		out = append(out, fit(g, maxName))
	}
	if b, _ := json.Marshal(out); len(b) <= maxAttrs {
		return out
	}
	var kept []string
	size := 0
	for _, g := range out[:min(len(out), maxGroup)] {
		g = fit(g, maxShort)
		b, _ := json.Marshal(g) // as the core measures it: a character can be six bytes
		if size += len(b) + 1; size > maxAttrs {
			break
		}
		kept = append(kept, g)
	}
	return append(kept, fmt.Sprintf("[cut: the first %d of %d groups]", len(kept), len(gs)))
}

// refused says whether err is the core's refusal of the record itself (400, or 413 for its size), and which part of the record it names, in our words: the core's message is
// for the log, and can quote the record.
func refused(err error) (part string, ok bool) {
	var ae *client.APIError
	if !errors.As(err, &ae) || (ae.Status != 400 && ae.Status != 413) {
		return "", false
	}
	for _, p := range []string{"state_change", "correlation", "resource", "attribution", "actor", "action", "integrity", "times", "source", "scope"} {
		if strings.Contains(ae.Message, p) {
			return p, true
		}
	}
	return "the record", true
}

// withNote is r with a note at the end of integrity.method (at most 128 bytes): what the record leaves out, and why.
func withNote(r client.ProviderEvent, note string) client.ProviderEvent {
	in := map[string]any{}
	for k, v := range r.Integrity {
		in[k] = v
	}
	m, _ := in["method"].(string)
	in["method"] = cut(m, 128-len(note)) + note
	r.Integrity = in
	return r
}

// withoutContent is req with the hash and size of each object in place of its content, nil when it carries none.
func withoutContent(req *client.RecordRequest, beforeHash, afterHash string) *client.RecordRequest {
	if req.Record.StateChange == nil {
		return nil
	}
	side := func(k, hash string) any {
		o, _ := req.Record.StateChange[k].(map[string]any)
		if o == nil || o["truncated"] == true && o["sha256"] == hash { // shortened already (stateSide); an object can have a field "truncated" of its own
			return req.Record.StateChange[k]
		}
		b, _ := json.Marshal(o)
		return map[string]any{"truncated": true, "sha256": hash, "bytes": len(b)}
	}
	r := withNote(req.Record, "; content left out: the core refused it")
	r.StateChange = map[string]any{"before": side("before", beforeHash), "after": side("after", afterHash)}
	return &client.RecordRequest{Kind: req.Kind, Record: r}
}

// minimal is the record of an event whose own text the core refuses: the collector's identity for it, when it happened,
// and the outcome. The verb is one of the five that change something; nothing else in it is from the event. It has the
// event id the full record would have had, so the event is one record however it is delivered again.
func minimal(req *client.RecordRequest, part string) *client.RecordRequest {
	r := req.Record
	level, _ := r.Source["level"].(string)
	switch level {
	case "Metadata", "Request", "RequestResponse", "watch":
	default:
		level = "Metadata"
	}
	verb, _ := r.Action["verb"].(string)
	switch verb {
	case "create", "update", "patch", "delete", "deletecollection":
	default:
		verb = "write"
	}
	action := map[string]any{"verb": verb, "api": "unreported." + verb, "succeeded": r.Action["succeeded"] == true}
	if r.Action["protects_monitoring"] == true {
		action["protects_monitoring"] = true
	}
	m := client.ProviderEvent{Scope: r.Scope,
		Source:    map[string]any{"name": r.Source["name"], "event_id": r.Source["event_id"], "level": level},
		Resource:  map[string]any{"kind": "Unreported", "id": "-"},
		Actor:     map[string]any{"subject": "unreported (the core refused the full record)"},
		Action:    action,
		Integrity: r.Integrity,
		Times:     r.Times,
	}
	m = withNote(m, "; minimal record: the core refused "+part)
	return &client.RecordRequest{Kind: req.Kind, Record: m}
}

// record posts the first of reqs, and the next one only when the core refuses the one before (refused). object names what
// it is about in the log. It returns the error of the last one tried.
func (c *Collector) record(ctx context.Context, object string, first *client.RecordRequest, next ...func(part string) *client.RecordRequest) (*client.RecordRef, error) {
	ref, err := c.d.Core.Record(ctx, first)
	why, short := err, false
	for _, f := range next {
		part, is := refused(err)
		if !is {
			break
		}
		req := f(part)
		if req == nil {
			continue
		}
		short = true
		ref, err = c.d.Core.Record(ctx, req)
	}
	_, still := refused(err)
	c.mu.Lock()
	c.refusedAll = still
	c.mu.Unlock()
	switch {
	case still:
		return nil, fmt.Errorf("the core refuses even a record with nothing from the event in it: the cluster name, the source name or the core's version is wrong: %w", err)
	case err != nil:
		return nil, err
	case short && !ref.Duplicate:
		c.metrics.shortened()
		c.cfg.Log.Warn("the core refused a record; a shorter one is recorded in its place", "kind", first.Kind, "seq", ref.Seq, "object", cut(object, 300), "refusal", cut(why.Error(), 500))
	}
	return ref, nil
}

// recordObservation posts an observation, shorter when the core refuses it.
func (c *Collector) recordObservation(ctx context.Context, object string, req *client.RecordRequest, beforeHash, afterHash string) (*client.RecordRef, error) {
	return c.record(ctx, object, req,
		func(string) *client.RecordRequest { return withoutContent(req, beforeHash, afterHash) },
		func(part string) *client.RecordRequest { return minimal(req, part) })
}

// recordAssessment posts an assessment, without its detail and grant when the core refuses it.
func (c *Collector) recordAssessment(ctx context.Context, object string, req *client.RecordRequest, severity string) (*client.RecordRef, error) {
	return c.record(ctx, object, req, func(part string) *client.RecordRequest {
		r := req.Record
		r.Attribution = map[string]any{"signal": req.Record.Attribution["signal"],
			"detail": fmt.Sprintf("[%s] the detail is left out: the core refused %s", severity, part)}
		return &client.RecordRequest{Kind: req.Kind, Record: r}
	})
}

// sharedIDs remembers the last audit ids and the event each was seen on, to tell when one id is on two events. It keeps
// hashes: an audit id is as long as a request header may be.
type sharedIDs struct {
	max   int
	seen  map[[16]byte]string
	order [][16]byte
	head  int
}

// other notes the event and says whether its audit id was last seen on another one.
func (s *sharedIDs) other(auditID, event string) bool {
	sum := sha256.Sum256([]byte(auditID))
	k := [16]byte(sum[:16])
	if prior, ok := s.seen[k]; ok {
		s.seen[k] = event
		return prior != event
	}
	if s.seen == nil {
		s.seen = map[[16]byte]string{}
	}
	if len(s.order) < s.max {
		s.order = append(s.order, k)
	} else {
		delete(s.seen, s.order[s.head])
		s.order[s.head] = k
		s.head = (s.head + 1) % s.max
	}
	s.seen[k] = event
	return false
}
