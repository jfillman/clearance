package server_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/kinds/kindstest"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/schemas"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The principals of the readback tests: db-gate holds as one job and reports as another, helm-gate is another
// registered gate, and old-gate's kinds do not name the record.
const (
	dbHold   = "ci/db-hold"
	dbReport = "ci/db-report"
	helmJob  = "ci/helm-job"
	oldJob   = "ci/old-job"

	rbChange = "ch-00000000000000a1"
	rbOther  = "ch-00000000000000a2" // applied, with no description
	rbNone   = "ch-00000000000000a3" // cleared, with no outcome
	rbFailed = "ch-00000000000000a4" // its outcome says not applied
	rbOld    = "ch-00000000000000a5" // registered by old-gate
)

func readbackCore(t *testing.T) *fixture {
	t.Helper()
	cfg := config(t, "")
	ps, err := server.ParseProviders(`[{"name": "db-gate", "version": "1", "principals": ["ci/db-*"]},
 {"name": "helm-gate", "version": "1", "principals": ["ci/helm-*"]},
 {"name": "old-gate", "version": "1", "principals": ["ci/old-*"], "kinds": ["deploy.outcome", "deploy.exception"]}]`)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Providers = ps
	return newFixture(t, cfg)
}

// readbackFixture is a core with five changes of a table whose /checksum has a digest and whose /password is sensitive.
func readbackFixture(t *testing.T) *fixture {
	t.Helper()
	f := readbackCore(t)
	desc := &describe.Description{}
	raw, err := json.Marshal(kindstest.Description(t, "prod", nil, describe.Item{Type: "table", ID: "public.accounts", Op: "update",
		Fields: []string{"/owner"}, ValueDigests: map[string]string{"/checksum": strings.Repeat("ab", 32), "/password": describe.ValuePresent}}))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, desc); err != nil {
		t.Fatal(err)
	}
	applied := &gate.Outcome{Seq: 7, Applied: true, At: "2026-02-01T10:20:00Z"}
	f.putChange(gate.Change{ID: rbChange, RegisteredBy: dbHold, Description: desc, Outcome: applied})
	f.putChange(gate.Change{ID: rbOther, RegisteredBy: dbHold, Outcome: applied})
	f.putChange(gate.Change{ID: rbNone, RegisteredBy: dbHold, Description: desc})
	f.putChange(gate.Change{ID: rbFailed, RegisteredBy: dbHold, Description: desc, Outcome: &gate.Outcome{Seq: 8, At: "2026-02-01T10:20:00Z"}})
	f.putChange(gate.Change{ID: rbOld, RegisteredBy: oldJob, Description: desc, Outcome: applied})
	return f
}

func (f *fixture) putChange(c gate.Change) {
	f.t.Helper()
	c.App, c.Env, c.Cluster, c.Repo, c.Head, c.State = "billing", "prod", "db-main", "example/migrations", headSHA, gate.StateCleared
	raw, err := json.Marshal(c)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.core.Store.Atomic(context.Background(), func(tx store.Tx) error {
		return tx.PutChange(context.Background(), store.Change{ID: c.ID, App: c.App, Env: c.Env, State: c.State, Repo: c.Repo,
			Head: c.Head, ExpiresAt: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Record: raw})
	}); err != nil {
		f.t.Fatal(err)
	}
}

func rbValue(pointer, check string, matched any) map[string]any {
	return map[string]any{"type": "table", "id": "public.accounts", "pointer": pointer, "check": check, "matched": matched}
}

// readbackBody is a deploy.readback db-gate may write, edited by edit (its record and its readback object).
func readbackBody(edit func(body, rec, rb map[string]any)) map[string]any {
	rb := map[string]any{"status": "ran", "at": "2026-02-01T10:21:00Z", "values": []any{
		rbValue("/checksum", "value", true), rbValue("/password", "presence", true)}}
	rec := map[string]any{"app": "billing", "change": map[string]any{"id": rbChange},
		"destination": map[string]any{"cluster": "db-main", "environment": "prod"},
		"source":      map[string]any{"name": "db-gate", "event_id": "db-gate-0123456789abcdef01234567"}, "readback": rb}
	body := map[string]any{"provider": "db-gate", "kind": "deploy.readback", "record": rec}
	if edit != nil {
		edit(body, rec, rb)
	}
	return body
}

// The provider that registered the change records its readback, from another principal of it than the one that held. The
// record is the change's id, its app and destination and the readback; only provider, caller and ts are verified; it is
// valid against the published schema; and the change is not moved.
func TestTheProviderThatRegisteredAChangeRecordsItsReadback(t *testing.T) {
	f := readbackFixture(t)
	before, err := f.core.Store.Change(context.Background(), rbChange)
	if err != nil {
		t.Fatal(err)
	}
	a := f.do("POST", "/v1/records", dbReport, readbackBody(nil)).want(t, 200, "")
	recs := f.records()
	if len(recs) != 1 || recs[0]["hash"] != a.body["hash"] || recs[0]["tool"] != "deploy.readback" || recs[0]["boundary"] != "deployment" {
		t.Fatalf("%v", recs)
	}
	r := plain(t, recs[0])
	// subject is in every provider record's list: the core derived that there is none.
	if got := anyStrings(r["verified"]); !slices.Equal(slices.Sorted(slices.Values(got)), []string{"caller", "provider", "subject", "ts"}) || r["subject"] != nil {
		t.Errorf("verified: %v", got)
	}
	want := map[string]any{"status": "ran", "at": "2026-02-01T10:21:00Z", "values": []any{
		rbValue("/checksum", "value", true), rbValue("/password", "presence", true)}}
	if got, exp := jsonText(t, r["readback"]), jsonText(t, want); got != exp {
		t.Errorf("readback %s, want %s", got, exp)
	}
	validEvidence(t, r)
	// The provider's own event id: a repeat is the first record.
	if b := f.do("POST", "/v1/records", dbReport, readbackBody(nil)).want(t, 200, ""); b.body["duplicate"] != true {
		t.Errorf("a repeat: %v", b.body)
	}
	after, err := f.core.Store.Change(context.Background(), rbChange)
	if err != nil || string(after.Record) != string(before.Record) || after.State != before.State {
		t.Errorf("a readback moved the change: %v", err)
	}
	if ok, bad := evidence.Verify(f.records()); !ok {
		t.Errorf("the chain breaks at %d", bad)
	}
}

func TestAFailedReadbackCarriesItsReasonAndNoValues(t *testing.T) {
	f := readbackFixture(t)
	for _, reason := range gate.ReadbackReasons {
		f.do("POST", "/v1/records", dbReport, readbackBody(func(_, rec, rb map[string]any) {
			rb["status"], rb["reason"] = "failed", reason
			delete(rb, "values")
			delete(rec, "source")
		})).want(t, 200, "")
		recs := f.records()
		r := plain(t, recs[len(recs)-1])
		if got := jsonText(t, r["readback"]); got != `{"at":"2026-02-01T10:21:00Z","reason":"`+reason+`","status":"failed"}` {
			t.Errorf("%s: %s", reason, got)
		}
		validEvidence(t, r)
	}
	// A readback that compared nothing says so with an empty list, and a cut list says it was cut.
	f.do("POST", "/v1/records", dbReport, readbackBody(func(_, rec, rb map[string]any) {
		rb["truncated"] = true
		delete(rb, "values")
		delete(rec, "source")
	})).want(t, 200, "")
	recs := f.records()
	r := plain(t, recs[len(recs)-1])
	if got := jsonText(t, r["readback"]); got != `{"at":"2026-02-01T10:21:00Z","status":"ran","truncated":true,"values":[]}` {
		t.Error(got)
	}
	validEvidence(t, r)
}

// Each of these is refused and nothing is written.
func TestReadbackRefusals(t *testing.T) {
	f := readbackFixture(t)
	type edit = func(body, rec, rb map[string]any)
	id := func(v string) edit { return func(_, rec, _ map[string]any) { rec["change"] = map[string]any{"id": v} } }
	values := func(v ...any) edit { return func(_, _, rb map[string]any) { rb["values"] = v } }
	member := func(k string, v any) edit { return func(_, _, rb map[string]any) { rb[k] = v } }
	field := func(k string, v any) edit { return func(_, rec, _ map[string]any) { rec[k] = v } }
	failed := func(k string, v any) edit {
		return func(_, _, rb map[string]any) {
			rb["status"], rb["reason"] = "failed", "timeout"
			delete(rb, "values")
			rb[k] = v
		}
	}
	entry := func(k string, v any) edit {
		return func(_, _, rb map[string]any) { rb["values"].([]any)[0].(map[string]any)[k] = v }
	}
	many := make([]any, 0, gate.MaxReadbackValues+1)
	for range cap(many) {
		many = append(many, map[string]any{"type": "t", "id": "i", "pointer": "/p", "check": "value", "matched": true})
	}
	secret := "hunter2-example"
	for _, c := range []struct {
		name   string
		who    string
		edit   edit
		status int
		says   string
	}{
		// What a gate may not claim.
		{"check value on a sensitive field", dbReport, values(rbValue("/password", "value", true)), 400, "values[0].check is presence"},
		{"check presence on a field with a digest", dbReport, values(rbValue("/checksum", "presence", true)), 400, "values[0].check is value"},
		{"an item the change does not have", dbReport, entry("id", secret), 400, "values[0] is not a value"},
		{"a type the change does not have", dbReport, entry("type", secret), 400, "values[0] is not a value"},
		{"a pointer the change does not have", dbReport, entry("pointer", "/"+secret), 400, "values[0] is not a value"},
		{"a field the change names and declares no value for", dbReport, entry("pointer", "/owner"), 400, "values[0] is not a value"},
		{"a value listed twice", dbReport, values(rbValue("/checksum", "value", true), rbValue("/checksum", "value", false)), 400, "values[1] is listed twice"},
		{"an unknown check", dbReport, entry("check", "sampled"), 400, "check is one of"},
		{"no matched", dbReport, entry("matched", nil), 400, "values[0]"},
		{"too many values", dbReport, values(many...), 400, "at most 2000"},
		// No text of the sender's own.
		{"an extra member of an entry", dbReport, entry("detail", secret), 400, "unknown field"},
		{"a digest in an entry", dbReport, entry("digest", strings.Repeat("a", 64)), 400, "unknown field"},
		{"an extra member of the readback", dbReport, member("detail", secret), 400, "unknown field"},
		{"a digest in the readback", dbReport, member("digest", strings.Repeat("a", 64)), 400, "unknown field"},
		{"a result", dbReport, field("result", secret), 400, "carries only"},
		{"a target", dbReport, field("target", secret), 400, "carries only"},
		{"an intent", dbReport, field("intent", secret), 400, "carries only"},
		{"an empty outcome", dbReport, field("outcome", map[string]any{}), 400, "carries only"},
		{"an extra member of the change", dbReport, field("change", map[string]any{"id": rbChange, "note": secret}), 400, "change is {id}"},
		{"an extra member of the destination", dbReport, field("destination", map[string]any{"cluster": "db-main", "environment": "prod", "note": secret}), 400, "destination is"},
		{"an extra member of the source", dbReport, field("source", map[string]any{"name": "db-gate", "event_id": "e", "note": secret}), 400, "source is"},
		{"another source's name", dbReport, field("source", map[string]any{"name": secret, "event_id": "e"}), 400, "source is"},
		{"an event id that is text", dbReport, field("source", map[string]any{"name": "db-gate", "event_id": "it said " + secret}), 400, "source is"},
		{"a time that is text", dbReport, member("at", secret), 400, "readback.at"},
		{"a time in another form", dbReport, member("at", "2026-02-01T10:21:00.123456789Z"), 400, "readback.at"},
		// The status and the reason.
		{"failed with values", dbReport, failed("values", []any{rbValue("/checksum", "value", true)}), 400, "carries no values"},
		{"failed with an empty list", dbReport, failed("values", []any{}), 400, "carries no values"},
		{"failed and truncated", dbReport, failed("truncated", true), 400, "no truncated"},
		{"an unknown reason", dbReport, failed("reason", secret), 400, "reason is one of"},
		{"failed with no reason", dbReport, failed("reason", ""), 400, "reason is one of"},
		{"ran with a reason", dbReport, member("reason", "timeout"), 400, "carries no reason"},
		{"an unknown status", dbReport, member("status", "skipped"), 400, "status is one of"},
		// What it is about.
		{"another app", dbReport, field("app", "web"), 400, "the change's own"},
		{"another environment", dbReport, field("destination", map[string]any{"cluster": "db-main", "environment": "dev"}), 400, "the change's own"},
		{"another target", dbReport, field("destination", map[string]any{"cluster": "db-other", "environment": "prod"}), 400, "the change's own"},
		{"no readback", dbReport, field("readback", nil), 400, "carries readback"},
		{"no change", dbReport, field("change", nil), 400, "carries change"},
		{"a malformed change id", dbReport, id("ch-1"), 400, "change.id"},
		{"an unknown change", dbReport, id("ch-ffffffffffffffff"), 400, "no such change"},
		{"a change with no description", dbReport, id(rbOther), 400, "no description"},
		{"a change with no outcome", dbReport, id(rbNone), 409, "no outcome"},
		{"a change that was not applied", dbReport, id(rbFailed), 409, "no outcome"},
		// Who may write it.
		{"another provider", helmJob, func(body, rec, _ map[string]any) {
			body["provider"] = "helm-gate"
			delete(rec, "source")
		}, 403, "only the provider that registered"},
		{"another provider's principal under this one's name", helmJob, nil, 403, "not the registered provider"},
		{"a provider whose kinds do not name it", oldJob, func(body, rec, _ map[string]any) {
			body["provider"] = "old-gate"
			rec["change"] = map[string]any{"id": rbOld}
			delete(rec, "source")
		}, 403, "may not write deploy.readback"},
		{"a person", "user:dana", nil, 403, "not a registered provider"},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := len(f.records())
			defer func() {
				if n := len(f.records()) - before; n != 0 {
					t.Errorf("a refused readback was written: %d records", n)
				}
			}()
			a := f.do("POST", "/v1/records", c.who, readbackBody(c.edit)).want(t, c.status, c.says)
			if c.status == 400 && c.says != "unknown field" && strings.Contains(jsonText(t, a.body), secret) {
				t.Errorf("the answer repeats what was sent: %v", a.body)
			}
		})
	}
	// The object belongs to this kind alone.
	f.do("POST", "/v1/records", dbReport, map[string]any{"provider": "db-gate", "kind": "deploy.outcome", "record": map[string]any{
		"app": "billing", "target": "db-main", "outcome": map[string]any{"applied": true},
		"readback": map[string]any{"status": "ran", "at": "2026-02-01T10:21:00Z"}}}).want(t, 400, "readback is a deploy.readback field")
	if n := len(f.records()); n != 0 {
		t.Fatalf("%d records", n)
	}
}

func validEvidence(t *testing.T, r map[string]any) {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(schemas.EvidenceV1)))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("urn:evidence", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("urn:evidence")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(any(r)); err != nil {
		t.Errorf("not valid against the evidence schema: %v", err)
	}
}

// plain is a record as a reader of the chain decodes it.
func plain(t *testing.T, r store.Record) map[string]any {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(strings.NewReader(jsonText(t, r)))
	if err != nil {
		t.Fatal(err)
	}
	return v.(map[string]any)
}

func jsonText(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The closed lists the published schema and the contract print are the ones the core holds a record to, and neither the
// readback object nor an entry takes another member.
func TestTheReadbackListsAreTheSchemas(t *testing.T) {
	type object struct {
		Additional *bool `json:"additionalProperties"`
		Props      map[string]struct {
			Enum []string `json:"enum"`
		} `json:"properties"`
	}
	check := func(where string, rb, entry object) {
		t.Helper()
		for _, o := range []object{rb, entry} {
			if o.Additional == nil || *o.Additional {
				t.Errorf("%s: the object takes another member: %+v", where, o)
			}
		}
		for name, c := range map[string]struct{ got, want []string }{
			"status": {rb.Props["status"].Enum, gate.ReadbackStatuses},
			"reason": {rb.Props["reason"].Enum, gate.ReadbackReasons},
			"check":  {entry.Props["check"].Enum, gate.ReadbackChecks},
		} {
			if len(c.want) == 0 || !slices.Equal(c.got, c.want) {
				t.Errorf("%s: %s is %v, the core's %v", where, name, c.got, c.want)
			}
		}
	}
	decode := func(raw []byte, v any) {
		t.Helper()
		if err := json.Unmarshal(raw, v); err != nil {
			t.Fatal(err)
		}
	}
	var s struct {
		Revision int                        `json:"x-clearance-revision"`
		Props    map[string]json.RawMessage `json:"properties"`
	}
	var rb object
	var list struct {
		Props struct {
			Values struct {
				MaxItems int    `json:"maxItems"`
				Items    object `json:"items"`
			} `json:"values"`
		} `json:"properties"`
	}
	decode(schemas.EvidenceV1, &s)
	decode(s.Props["readback"], &rb)
	decode(s.Props["readback"], &list)
	if s.Revision < 17 || list.Props.Values.MaxItems != gate.MaxReadbackValues {
		t.Errorf("revision %d, at most %d values", s.Revision, list.Props.Values.MaxItems)
	}
	check("evidence schema", rb, list.Props.Values.Items)

	raw, err := server.Contract()
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	var crb, entry object
	decode(raw, &c)
	decode(c.Components.Schemas["Readback"], &crb)
	decode(c.Components.Schemas["ReadbackValue"], &entry)
	check("contract", crb, entry)
}
