package receiver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// Formats a Receiver accepts at POST /audit.
const (
	// FormatEventList is the kube-apiserver audit webhook backend's body: one audit.k8s.io EventList.
	FormatEventList = "eventlist"
	// FormatForwarder is the body an OpenShift Logging ClusterLogForwarder http output sends: records, either as
	// one JSON object per line or as one JSON array, each an audit event the collector may have wrapped.
	FormatForwarder = "forwarder"
)

// ParseForwarder reads a cluster log forwarder's http batch into raw audit events. A batch is a JSON array of records,
// or records one per line (NDJSON), or a single record. A record is either the audit event itself (it has an auditID)
// or an envelope whose `message` holds the event, as a JSON string or as an object. The envelope's own fields (the
// collector's timestamp, hostname, log_type, log_source, cluster id) are not read: the event's own fields are the
// evidence. A record that holds no audit event is an error, so a forwarder pointed at the wrong input is refused
// loudly rather than acknowledged and ignored.
func ParseForwarder(body []byte) ([]json.RawMessage, error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil, errors.New("empty batch")
	}
	var recs []json.RawMessage
	if body[0] == '[' {
		if err := json.Unmarshal(body, &recs); err != nil {
			return nil, err
		}
	} else {
		for i, line := range bytes.Split(body, []byte("\n")) {
			if line = bytes.TrimSpace(line); len(line) == 0 {
				continue
			}
			if !json.Valid(line) {
				return nil, fmt.Errorf("line %d is not JSON", i+1)
			}
			recs = append(recs, json.RawMessage(append([]byte(nil), line...)))
		}
	}
	out := make([]json.RawMessage, 0, len(recs))
	for i, r := range recs {
		ev, err := unwrap(r)
		if err != nil {
			return nil, fmt.Errorf("record %d: %w", i, err)
		}
		out = append(out, ev)
	}
	return out, nil
}

func unwrap(r json.RawMessage) (json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(r, &m); err != nil {
		return nil, errors.New("not a JSON object")
	}
	if _, ok := m["auditID"]; ok {
		return r, nil
	}
	msg, ok := m["message"]
	if !ok {
		return nil, errors.New("no auditID and no message: not an audit event")
	}
	if len(msg) > 0 && msg[0] == '"' {
		var s string
		if err := json.Unmarshal(msg, &s); err != nil {
			return nil, err
		}
		msg = json.RawMessage(s)
	}
	var inner map[string]json.RawMessage
	if err := json.Unmarshal(msg, &inner); err != nil {
		return nil, errors.New("message is not a JSON audit event")
	}
	if _, ok := inner["auditID"]; !ok {
		return nil, errors.New("message holds no auditID: not an audit event")
	}
	return msg, nil
}

// seenIDs is a bounded set of audit ids: the oldest is forgotten first. It is memory only; after a restart the core's
// de-duplication on source.event_id is the backstop.
type seenIDs struct {
	max   int
	set   map[string]struct{}
	order []string
	head  int
}

func newSeen(max int) *seenIDs { return &seenIDs{max: max, set: make(map[string]struct{}, max)} }

func (s *seenIDs) has(id string) bool { _, ok := s.set[id]; return ok }

func (s *seenIDs) add(id string) {
	if _, ok := s.set[id]; ok {
		return
	}
	if len(s.order) < s.max {
		s.order = append(s.order, id)
	} else {
		delete(s.set, s.order[s.head])
		s.order[s.head] = id
		s.head = (s.head + 1) % s.max
	}
	s.set[id] = struct{}{}
}

func auditIDOf(item []byte) string {
	var m struct {
		AuditID string `json:"auditID"`
	}
	_ = json.Unmarshal(item, &m)
	return m.AuditID
}
