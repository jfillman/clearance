package decide

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/evidence"
)

// setAt sets the member at a dotted path of a decoded JSON object.
func setAt(t *testing.T, doc map[string]any, path string, v any) {
	t.Helper()
	parts := strings.Split(path, ".")
	for _, p := range parts[:len(parts)-1] {
		next, ok := doc[p].(map[string]any)
		if !ok {
			t.Fatalf("the document has no %s (%s)", p, path)
		}
		doc = next
	}
	doc[parts[len(parts)-1]] = v
}

func withField(t *testing.T, doc, path, v string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(doc), &m); err != nil {
		t.Fatal(err)
	}
	setAt(t, m, path, v)
	return mustJSON(t, m)
}

// atCap are strings of exactly n bytes: one byte a character, two, and three with an ASCII remainder.
func atCap(n int) map[string]string {
	return map[string]string{"ascii": strings.Repeat("a", n), "two-byte": strings.Repeat("é", n/2) + strings.Repeat("a", n%2),
		"three-byte": strings.Repeat("の", n/3) + strings.Repeat("a", n%3)}
}

// wantTooLong checks that err names the field and the length of v, and nothing of v.
func wantTooLong(t *testing.T, err error, field, v string, max int) {
	t.Helper()
	var long *evidence.IdentifierError
	if !errors.As(err, &long) {
		t.Fatalf("%s of %d bytes: %v, want an IdentifierError", field, len(v), err)
	}
	if long.Field != field || long.Length != len(v) || long.Max != max {
		t.Fatalf("got %+v, want %s, %d bytes, at most %d", *long, field, len(v), max)
	}
	if strings.Contains(err.Error(), v[:24]) {
		t.Fatalf("the error quotes the value: %.200s", err)
	}
}

func identifierDocs(t *testing.T) (open, call string) {
	t.Helper()
	parent := "s-parent"
	state := SessionState{ID: "s-1", Principal: "user:a", Agent: "coder", TaskID: "t-1", ParentID: &parent,
		Limits: baseLimits(), ExpiresAt: t0.Add(1800e9)}
	sa := "agents/coder"
	open = fmt.Sprintf(openDoc, "user:a", "user", `{"task_id":"t-1"}`, `,"agent":`+agentJSON(t, "coder", "task", "delegated", &sa, baseLimits())+
		`,"live":`+mustJSON(t, state)+`,"hold":`+mustJSON(t, Hold{By: "user:b", Until: t0, Reason: "maintenance"}))
	call = `{"subject":{"type":"principal","id":"user:a","properties":{"kind":"user","tier_ceiling":1}},
	 "action":{"name":"tool.call","properties":{"args":{}}},"resource":{"type":"tool","id":"catalog.read"},
	 "context":{"now":"2026-09-26T12:00:00Z","session_id":"s-1","session":` + mustJSON(t, state) + `,
	  "scope":{"agent_kind":"task","deny_paths":[],"repos_allow":[],"api_allow":[],"field_deny":[],"field_allow":[]}}}`
	reqJSON(t, open)
	reqJSON(t, call)
	return open, call
}

func TestNativeIdentifiersAreCappedInBytes(t *testing.T) {
	open, call := identifierDocs(t)
	for _, c := range []struct {
		name, doc, path string
		max             int
	}{
		{"open", open, "subject.id", MaxSubjectID},
		{"open", open, "resource.id", MaxResourceID},
		{"open", open, "action.properties.task_id", MaxSessionID},
		{"open", open, "context.new_session_id", MaxSessionID},
		{"open", open, "context.agent.name", MaxResourceID},
		{"open", open, "context.agent.service_account", MaxSubjectID},
		{"open", open, "context.live.id", MaxSessionID},
		{"open", open, "context.live.task_id", MaxSessionID},
		{"open", open, "context.live.parent_id", MaxSessionID},
		{"open", open, "context.live.principal", MaxSubjectID},
		{"open", open, "context.live.agent", MaxResourceID},
		{"open", open, "context.hold.by", MaxSubjectID},
		{"open", open, "context.hold.reason", MaxHoldReason},
		{"call", call, "subject.id", MaxSubjectID},
		{"call", call, "resource.id", MaxResourceID},
		{"call", call, "context.session_id", MaxSessionID},
		{"call", call, "context.session.id", MaxSessionID},
		{"call", call, "context.session.task_id", MaxSessionID},
		{"call", call, "context.session.parent_id", MaxSessionID},
		{"call", call, "context.session.principal", MaxSubjectID},
		{"call", call, "context.session.agent", MaxResourceID},
	} {
		for kind, v := range atCap(c.max) {
			t.Run(c.name+"/"+c.path+"/"+kind, func(t *testing.T) {
				if len(v) != c.max {
					t.Fatalf("the test's value is %d bytes", len(v))
				}
				if _, err := DecodeEvaluation(strings.NewReader(withField(t, c.doc, c.path, v))); err != nil {
					t.Fatalf("exactly at the cap: %.200s", err)
				}
				_, err := DecodeEvaluation(strings.NewReader(withField(t, c.doc, c.path, v+"a")))
				wantTooLong(t, err, c.path, v+"a", c.max)
			})
		}
	}
}

// A session opened without a task id gets "t-" and its own id without "s-", and that task id is in every later request.
func TestAnOpenIsRefusedWhenItsOwnTaskIDWouldBeTooLong(t *testing.T) {
	open, _ := identifierDocs(t)
	open = withField(t, open, "action.properties.task_id", "")
	for _, c := range []struct {
		id  string
		max int // 0: accepted
	}{
		{"s-" + strings.Repeat("a", 254), 0}, {strings.Repeat("a", 254), 0}, {strings.Repeat("a", 255), 254}, {strings.Repeat("a", 256), 254},
	} {
		_, err := DecodeEvaluation(strings.NewReader(withField(t, open, "context.new_session_id", c.id)))
		if c.max == 0 {
			if err != nil {
				t.Errorf("an id of %d bytes: %.200s", len(c.id), err)
			}
			if n := len(defaultTaskID(c.id)); n > MaxSessionID {
				t.Errorf("an accepted id gives a task id of %d bytes", n)
			}
			continue
		}
		wantTooLong(t, err, "context.new_session_id", c.id, c.max)
	}
}

func TestForeignIdentifiersAreCappedInBytes(t *testing.T) {
	const call = `{"subject":{"type":"x","id":"agent:a"},"action":{"name":"tools/call"},"resource":{"type":"tool","id":"t"}}`
	for _, doc := range []string{call, strings.Replace(call, "tools/call", "resources/read", 1), strings.Replace(call, "tools/call", "ping", 1)} {
		for path, max := range map[string]int{"subject.id": MaxSubjectID, "resource.id": MaxResourceID} {
			for kind, v := range atCap(max) {
				r, err := DecodeForeign(strings.NewReader(withField(t, doc, path, v)))
				if err != nil {
					t.Fatalf("%s %s, exactly at the cap: %.200s", path, kind, err)
				}
				if got := map[string]string{"subject.id": r.Subject.ID, "resource.id": r.Resource.ID}[path]; got != v {
					t.Fatalf("%s %s was read as %d bytes", path, kind, len(got))
				}
				r, err = DecodeForeign(strings.NewReader(withField(t, doc, path, v+"a")))
				if !errors.Is(err, ErrForeignUnparsable) {
					t.Fatalf("%s %s: %.200v", path, kind, err)
				}
				wantTooLong(t, err, path, v+"a", max)
				if path == "subject.id" && r != nil {
					t.Fatal("a request came back without a subject to name")
				}
				if path == "resource.id" && (r == nil || r.Subject.ID != "agent:a" || r.Resource.ID != "") {
					t.Fatalf("the request without its resource.id: %.200v", r)
				}
			}
		}
	}
}

// The maxbytes tags are what the contract publishes, and the constants are what the parsers hold a request to.
func TestTheMaxbytesTagsAreTheParsersCaps(t *testing.T) {
	for _, c := range []struct {
		v     any
		field string
		max   int
	}{
		{Subject{}, "ID", MaxSubjectID}, {Resource{}, "ID", MaxResourceID}, {ActionProperties{}, "TaskID", MaxSessionID},
		{Context{}, "SessionID", MaxSessionID}, {Context{}, "NewSessionID", MaxSessionID},
		{SessionState{}, "ID", MaxSessionID}, {SessionState{}, "TaskID", MaxSessionID}, {SessionState{}, "ParentID", MaxSessionID},
		{SessionState{}, "Principal", MaxSubjectID}, {SessionState{}, "Agent", MaxResourceID},
		{Hold{}, "By", MaxSubjectID}, {Hold{}, "Reason", MaxHoldReason},
		{AgentDef{}, "Name", MaxResourceID}, {AgentDef{}, "ServiceAccount", MaxSubjectID},
		{ForeignSubject{}, "ID", MaxSubjectID}, {ForeignEntity{}, "ID", MaxResourceID},
	} {
		f, ok := reflect.TypeOf(c.v).FieldByName(c.field)
		if !ok || f.Tag.Get("maxbytes") != strconv.Itoa(c.max) {
			t.Errorf("%T.%s has maxbytes %q, the parser's cap is %d", c.v, c.field, f.Tag.Get("maxbytes"), c.max)
		}
	}
}
