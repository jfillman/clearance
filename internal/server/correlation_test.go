package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/correlation"
	"github.com/jfillman/clearance/internal/server"
)

// Trace and business correlation (OC-1): the claimed trace_id, span_id and business_ref a record keeps, native and foreign.

const (
	traceA = "0af7651916cd43dd8448eb211c80319c"
	spanA  = "b7ad6b7169203331"
	tpA    = "00-" + traceA + "-" + spanA + "-01"
)

// withHeaders is f.do for a JSON body with request headers added.
func (f *fixture) withHeaders(path, token string, body any, hdr map[string][]string) answer {
	f.t.Helper()
	raw, ok := body.([]byte)
	if !ok {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			f.t.Fatal(err)
		}
	}
	req, err := http.NewRequest("POST", f.srv.URL+path, bytes.NewReader(raw))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	return f.send(req)
}

func correlationFixture(t *testing.T, key, capture string) *fixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bot.yaml"), []byte(botYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	prov := strings.Replace(foreignProviders, `"profile": "foreign"`, `"profile": "foreign", "intent_capture": "`+capture+`"`, 1)
	ps, err := server.ParseProviders(prov)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config(t, "")
	cfg.Providers, cfg.AgentsDir, cfg.CorrelationBusinessKey = ps, dir, key
	cfg.CorrelationHMACKey = hmacKeyA
	return newFixture(t, cfg)
}

var hmacKeyA, hmacKeyB = bytes.Repeat([]byte("a"), 32), bytes.Repeat([]byte("b"), 32)

func claimedNotVerified(t *testing.T, r map[string]any, fields ...string) {
	t.Helper()
	cl, ver := anyStrings(r["claimed"]), anyStrings(r["verified"])
	for _, k := range fields {
		if !slices.Contains(cl, k) || slices.Contains(ver, k) {
			t.Errorf("%s is not claimed: verified %v claimed %v", k, ver, cl)
		}
	}
}

// Done-when 1: a valid traceparent is recorded (claimed) and echoed, on a foreign and on a native decision.
func TestAValidTraceparentIsRecordedClaimedAndEchoed(t *testing.T) {
	f := correlationFixture(t, "", "redacted")
	a := f.withHeaders("/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "chat.recv", nil),
		map[string][]string{"Traceparent": {tpA}})
	a.want(t, 200, "")
	if a.body["trace_id"] != traceA || a.body["decision"] != true {
		t.Fatalf("answer: %v", a.body)
	}
	r := lastForeign(t, f)
	if r["trace_id"] != traceA || r["span_id"] != spanA {
		t.Fatalf("foreign record: %v", r)
	}
	claimedNotVerified(t, r, "trace_id", "span_id")

	// A native decision (the autopilot gateway's own profile) reads it the same way.
	n := f.withHeaders("/access/v1/evaluation", gw, request(t, prOpenAllowed, nil), map[string][]string{"Traceparent": {tpA}})
	n.want(t, 200, "")
	if n.body["trace_id"] != traceA {
		t.Fatalf("native answer: %v", n.body)
	}
	nr := f.records()
	var found bool
	for _, rec := range nr {
		if rec["trace_id"] == traceA && rec["profile"] == nil {
			found = true
			claimedNotVerified(t, rec, "trace_id", "span_id")
		}
	}
	if !found {
		t.Fatal("the native decision's record has no trace_id")
	}
	// A request with no header records and echoes nothing.
	b := f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "chat.recv", nil))
	if _, ok := b.body["trace_id"]; ok {
		t.Fatalf("an answer echoes a trace id the request had none of: %v", b.body)
	}
	if _, ok := lastForeign(t, f)["trace_id"]; ok {
		t.Fatal("a record has a trace_id the request had none of")
	}
	validate(t, f.records())
}

// Done-when 1: a malformed traceparent is not recorded and the call still decides.
func TestAMalformedTraceparentIsIgnoredAndTheCallStillDecides(t *testing.T) {
	f := correlationFixture(t, "", "redacted")
	z32, z16 := strings.Repeat("0", 32), strings.Repeat("0", 16)
	for name, hv := range map[string][]string{
		"too short":        {"00-" + traceA + "-" + spanA},
		"not hex":          {"00-" + strings.Repeat("g", 32) + "-" + spanA + "-01"},
		"upper case":       {"00-" + strings.ToUpper(traceA) + "-" + spanA + "-01"},
		"zero trace":       {"00-" + z32 + "-" + spanA + "-01"},
		"zero span":        {"00-" + traceA + "-" + z16 + "-01"},
		"version ff":       {"ff-" + traceA + "-" + spanA + "-01"},
		"v00 with a tail":  {tpA + "-extra"},
		"wrong separators": {"00_" + traceA + "_" + spanA + "_01"},
		"two headers":      {tpA, tpA},
		"junk":             {"hello"},
	} {
		a := f.withHeaders("/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "chat.recv", nil),
			map[string][]string{"Traceparent": hv})
		a.want(t, 200, "")
		if a.body["decision"] != true {
			t.Errorf("%s: the malformed header changed the decision: %v", name, a.body)
		}
		if _, ok := a.body["trace_id"]; ok {
			t.Errorf("%s: echoed", name)
		}
		r := lastForeign(t, f)
		for _, k := range []string{"trace_id", "span_id"} {
			if _, ok := r[k]; ok {
				t.Errorf("%s: %s recorded", name, k)
			}
		}
	}
	// A later version may carry more fields after a further dash.
	f.withHeaders("/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "chat.recv", nil),
		map[string][]string{"Traceparent": {"01-" + traceA + "-" + spanA + "-01-more"}}).want(t, 200, "")
	if lastForeign(t, f)["trace_id"] != traceA {
		t.Error("a version 01 traceparent with extra fields was refused")
	}
}

// Done-when 1: a business id is hashed by default and kept under intent_capture full; unconfigured, baggage is not read.
func TestABusinessIDIsHashedByDefaultAndKeptUnderFull(t *testing.T) {
	const bag = "other=1, ticket=JIRA%2D4521;prop=x, more=2"
	call := func(f *fixture, h map[string][]string) map[string]any {
		f.withHeaders("/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "chat.recv", nil), h).want(t, 200, "")
		return lastForeign(t, f)
	}
	hdr := map[string][]string{"Baggage": {bag}}

	def := correlationFixture(t, "ticket", "redacted")
	r := call(def, hdr)
	if r["business_ref"] != correlation.Ref(hmacKeyA, "JIRA-4521") || r["business_ref_key"] != correlation.KeyID(hmacKeyA) {
		t.Fatalf("default capture: %v %v", r["business_ref"], r["business_ref_key"])
	}
	claimedNotVerified(t, r, "business_ref")
	if !slices.Contains(anyStrings(r["verified"]), "business_ref_key") {
		t.Errorf("the key id is the core's own: %v", r["verified"])
	}

	full := correlationFixture(t, "ticket", "full")
	if r := call(full, hdr); r["business_ref"] != "JIRA-4521" {
		t.Fatalf("full capture: %v", r["business_ref"])
	}
	if _, ok := lastForeign(t, full)["business_ref_key"]; ok {
		t.Fatal("a kept value carries a key id")
	}

	// No key configured: the baggage is not read.
	off := correlationFixture(t, "", "full")
	if _, ok := call(off, hdr)["business_ref"]; ok {
		t.Fatal("business_ref recorded with no core.correlation.businessKey")
	}
	// A configured key the request lacks, or holds unusably, records nothing and does not fail the call.
	for name, bag := range map[string]string{"absent": "other=1", "empty": "ticket=", "too long": "ticket=" + strings.Repeat("x", 257),
		"control": "ticket=a%0Ab", "bad escape": "ticket=%zz", "not utf-8": "ticket=%ff", "oversize header": "a=" + strings.Repeat("b", 9000) + ",ticket=1"} {
		if _, ok := call(def, map[string][]string{"Baggage": {bag}})["business_ref"]; ok {
			t.Errorf("%s: business_ref recorded", name)
		}
	}
	validate(t, def.records())
	validate(t, full.records())
}

// Done-when 2: no rule or CEL input can see the group. The engine decides before the headers are read and takes only the
// request body; this proves the decision is the same whatever the correlation says, and that no decision package names it.
func TestNoRuleOrControlInputReadsTheCorrelation(t *testing.T) {
	f := correlationFixture(t, "ticket", "full")
	var want map[string]any
	for i, h := range []map[string][]string{
		nil,
		{"Traceparent": {tpA}, "Baggage": {"ticket=A-1"}},
		{"Traceparent": {"00-" + strings.Repeat("a", 32) + "-" + strings.Repeat("b", 16) + "-00"}, "Baggage": {"ticket=deny-me, x=y"}},
		{"Traceparent": {"garbage"}, "Baggage": {"ticket=%zz"}},
	} {
		a := f.withHeaders("/access/v1/evaluation", gw, request(t, prOpenDenied, nil), h)
		a.want(t, 200, "")
		ctx, _ := a.body["context"].(map[string]any)
		got := map[string]any{"decision": a.body["decision"], "rule": ctx["rule"], "reason": ctx["reason"], "message": ctx["message"]}
		if i == 0 {
			want = got
		} else if !jsonEq(want, got) {
			t.Fatalf("the correlation changed the decision: %v vs %v", want, got)
		}
	}
	// The same through the foreign profile.
	var fwant any
	for i, h := range []map[string][]string{nil, {"Traceparent": {tpA}, "Baggage": {"ticket=A-1"}}} {
		a := f.withHeaders("/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "metrics.query", nil), h)
		a.want(t, 200, "")
		got := []any{a.body["decision"], a.body["context"].(map[string]any)["reason"]}
		if i == 0 {
			fwant = got
		} else if !jsonEq(fwant, got) {
			t.Fatalf("foreign: the correlation changed the decision: %v vs %v", fwant, got)
		}
	}
	// Structurally: the packages that evaluate a rule, a control assertion or a gate predicate never name the fields.
	for _, dir := range []string{"../decide", "../gate", "../profile", "../statement", "../packet", "../opclass"} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, fn := range files {
			if strings.HasSuffix(fn, "_test.go") {
				continue
			}
			src, err := os.ReadFile(fn)
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range []string{"trace_id", "span_id", "business_ref"} {
				if bytes.Contains(src, []byte(`"`+k+`"`)) {
					t.Errorf("%s names %q: a rule, control or gate input may not read the correlation group", fn, k)
				}
			}
		}
	}
}

func jsonEq(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}
