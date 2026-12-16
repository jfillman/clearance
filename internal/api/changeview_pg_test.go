package api

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/store"
)

// v0.73.0's wording of a model-change reason, copied from internal/gate/classify.go at that tag: the login was hidden up
// to its FIRST "@" and the query was not.
var legacyUserinfo = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/@\s]*@`)

func legacyShow(v string) string {
	if v == "" {
		return "(none)"
	}
	return strconv.Quote(legacyUserinfo.ReplaceAllString(v, "${1}REDACTED@"))
}

// TestAChangeRowStoredBy073IsRedactedOnReadInPostgres stores a row as 0.73.0 wrote it in a real Postgres (jsonb rewrites its
// text: key order, spacing, escapes) and reads it through the API. It runs only on Postgres, so CI must not skip it: the go
// workflow runs it with -v and requires its PASS line.
func TestAChangeRowStoredBy073IsRedactedOnReadInPostgres(t *testing.T) {
	const (
		field = "/spec/predictor/model/storageUri"
		from  = "s3://u:pw9z@ss7@host/a?sig=old5ig&se=1"
		to    = "https://usr:pw9z@host/m?sig=abc123&se=2030&x=é"
	)
	secrets := []string{"pw9z", "ss7", "old5ig", "abc123", "usr:"}

	base := change("c-old", "gate-api", "holding", "group:default/team-gate", 2, "2026-11-01T10:00:00Z", nil)
	var c gate.Change
	if err := json.Unmarshal(base.Record, &c); err != nil {
		t.Fatal(err)
	}
	c.Objects = []gate.ObjectChange{{APIVersion: "serving.kserve.io/v1beta1", Kind: "InferenceService", Namespace: "ns", Name: "llm-é",
		Op: "changed", Fields: []string{field}, Images: []string{}, Digest: strings.Repeat("d", 64),
		Values: []gate.FieldValue{{Field: field, From: from, To: to}}}}
	c.Reasons = []gate.Reason{
		{Subject: "InferenceService ns/llm-é", Rule: "kind:InferenceService", Tier: 2},
		{Subject: fmt.Sprintf("InferenceService ns/llm-é: model changed from %s to %s (%s)", legacyShow(from), legacyShow(to), field),
			Rule: "model-change", Tier: 2},
	}
	raw, err := json.Marshal(&c)
	if err != nil {
		t.Fatal(err)
	}
	base.Record = raw
	w := world{changes: []store.Change{base}, events: []store.Event{deployEvent("deploy.request", base, "hangar-prod", "holding")}}

	var pgB *backend
	for i := range backends {
		if backends[i].name == "postgres" {
			pgB = &backends[i]
		}
	}
	h := newHarness(t, *pgB, w) // skips without CLEARANCE_TEST_DSN
	stored := func() string {
		conn, err := pgx.Connect(bg, h.dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(bg)
		var text string
		if err := conn.QueryRow(bg, "SELECT record::text FROM clearance_changes WHERE id = 'c-old'").Scan(&text); err != nil {
			t.Fatal(err)
		}
		return text
	}
	before := stored()
	for _, s := range secrets {
		if !strings.Contains(before, s) {
			t.Fatalf("the fixture's stored row lacks %q: %s", s, before)
		}
	}

	// What a read must show: the stored row (as jsonb gives it) with the values and the model-change reason redacted.
	want := func() map[string]any {
		var m map[string]any
		if err := json.Unmarshal([]byte(before), &m); err != nil {
			t.Fatal(err)
		}
		v := m["objects"].([]any)[0].(map[string]any)["values"].([]any)[0].(map[string]any)
		v["from"] = "s3://REDACTED@host/a?sig=REDACTED&se=REDACTED"
		v["to"] = "https://REDACTED@host/m?sig=REDACTED&se=REDACTED&x=REDACTED"
		m["reasons"].([]any)[1].(map[string]any)["subject"] = `InferenceService ns/llm-é: model changed from "s3://REDACTED@host/a?sig=REDACTED&se=REDACTED"` +
			` to "https://REDACTED@host/m?sig=REDACTED&se=REDACTED&x=REDACTED" (` + field + `)`
		return m
	}()
	check := func(name string, body []byte, got map[string]any) {
		t.Helper()
		for _, s := range secrets {
			if strings.Contains(string(body), s) {
				t.Errorf("%s shows %q: %s", name, s, body)
			}
		}
		for k, wv := range want {
			if gv, ok := got[k]; !ok || !jsonEqual(gv, wv) {
				t.Errorf("%s: %q is %v, want %v", name, k, gv, wv)
			}
		}
	}
	one := h.get("/v1/clearances/c-old", "audit")
	if one.status != 200 {
		t.Fatalf("%d %s", one.status, one.body)
	}
	check("the change", one.body, one.json(t))
	list := h.get("/v1/clearances", "audit")
	if list.status != 200 {
		t.Fatalf("%d %s", list.status, list.body)
	}
	var found bool
	for _, it := range items(list.json(t)) {
		if it["id"] == "c-old" {
			found = true
			check("the list", list.body, it)
		}
	}
	if !found {
		t.Fatalf("c-old is not in the list: %s", list.body)
	}

	// The store's own reads: the change, and the deploy feed's copy of it.
	raw1, err := h.srv.opt.Store.Change(bg, "c-old")
	if err != nil {
		t.Fatal(err)
	}
	var m1 map[string]any
	dec1(t, raw1, &m1)
	check("Store.Change", raw1, m1)
	if !jsonEqual(m1, want) {
		t.Errorf("Store.Change differs from the stored row apart from the redaction:\n got %s", raw1)
	}
	deps, err := h.srv.opt.Store.DeploysAfter(bg, -1, 100)
	if err != nil || len(deps) == 0 {
		t.Fatalf("deploy feed: %v %v", deps, err)
	}
	var m2 map[string]any
	dec1(t, deps[0].Change, &m2)
	check("the deploy feed", deps[0].Change, m2)

	if after := stored(); after != before {
		t.Errorf("the stored row changed:\n before %s\n after  %s", before, after)
	}
}

func dec1(t *testing.T, raw []byte, v any) {
	t.Helper()
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	if err := d.Decode(v); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
}

// jsonEqual compares two decoded JSON values, numbers by their text.
func jsonEqual(a, b any) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	var x, y any
	_ = json.Unmarshal(ab, &x)
	_ = json.Unmarshal(bb, &y)
	return reflect.DeepEqual(x, y)
}
