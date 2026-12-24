package store

import (
	"reflect"
	"strings"
	"testing"
)

// Whatever a record holds, it has a row: a member the index cannot hold is missing from it, and nothing else is lost.
func TestIndexSyncRecordNeverFails(t *testing.T) {
	str := func(s string) *string { return &s }
	long := strings.Repeat("x", MaxSyncIndexText+1)
	for name, c := range map[string]struct {
		raw  string
		want SyncIndexRow
	}{
		"not JSON":      {`{`, SyncIndexRow{}},
		"not an object": {`[1]`, SyncIndexRow{}},
		"empty":         {`{}`, SyncIndexRow{}},
		"every member": {`{"ts":"2026-11-01T00:00:00Z","tool":"deploy.exception","scope":"sc","source":{"name":"so"},"session":"se","task_id":"t",` +
			`"agent":"ag","app":"ap","principal":"p","decision":"d","rule":"r","coverage":"c","trace_id":"tr","change":{"id":"ch"},"exception":{"kind":"k"}}`,
			SyncIndexRow{TS: "2026-11-01T00:00:00Z", Tool: str("deploy.exception"), Scope: str("sc"), Source: str("so"), Session: str("se"), TaskID: str("t"),
				Agent: str("ag"), App: str("ap"), Principal: str("p"), Decision: str("d"), Rule: str("r"), Coverage: str("c"), TraceID: str("tr"),
				ChangeID: str("ch"), ExceptionKind: str("k"), Exception: true}},
		"wrong types":            {`{"ts":7,"tool":null,"scope":12,"source":"x","change":[1],"exception":{"kind":{}},"agent":"a"}`, SyncIndexRow{Agent: str("a")}},
		"too long, at the limit": {`{"task_id":"` + long + `","session":"` + long[1:] + `"}`, SyncIndexRow{Session: str(long[1:])}},
		"NUL":                    {`{"task_id":"a\u0000b","agent":"a"}`, SyncIndexRow{Agent: str("a")}},
		"another key's case":     {`{"Tool":"x","TOOL":"y"}`, SyncIndexRow{}},
		"coverage unavailable":   {`{"coverage":"coverage-unavailable"}`, SyncIndexRow{Coverage: str("coverage-unavailable"), Exception: true}},
		"a collector's healthy": {`{"tool":"observation.health","provider":{"name":"observe-x"},"health":{"state":"healthy"}}`,
			SyncIndexRow{Tool: str("observation.health"), HealthAnchor: true}},
		"the core's healthy": {`{"tool":"observation.health","provider":{"name":"clearance"},"health":{"state":"healthy"}}`,
			SyncIndexRow{Tool: str("observation.health")}},
		"a collector's degraded": {`{"tool":"observation.health","provider":{"name":"observe-x"},"health":{"state":"degraded"}}`,
			SyncIndexRow{Tool: str("observation.health")}},
	} {
		c.want.Seq = 9
		if got := IndexSyncRecord(SyncRecord{Seq: 9, Raw: []byte(c.raw)}); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// A query reads one index: the one with the fewest records, and scope alone has none of its own.
func TestSyncQueryLead(t *testing.T) {
	eq := func(cols ...string) (out []SyncCond) {
		for _, c := range cols {
			out = append(out, SyncCond{c, "v"})
		}
		return out
	}
	for _, c := range []struct {
		q          SyncQuery
		kind       SyncLead
		lead, rest []SyncCond
	}{
		{SyncQuery{}, SyncLeadTS, nil, nil},
		{SyncQuery{Equal: eq(SyncColAgent)}, SyncLeadTS, nil, eq(SyncColAgent)},
		{SyncQuery{Equal: eq(SyncColScope)}, SyncLeadTS, nil, eq(SyncColScope)},
		{SyncQuery{Equal: eq(SyncColTool)}, SyncLeadEqual, eq(SyncColTool), nil},
		{SyncQuery{Equal: eq(SyncColTool, SyncColScope, SyncColSource)}, SyncLeadEqual, eq(SyncColTool, SyncColScope), eq(SyncColSource)},
		{SyncQuery{Equal: eq(SyncColTool), Exceptions: true}, SyncLeadExceptions, nil, eq(SyncColTool)},
		{SyncQuery{Equal: eq(SyncColTask, SyncColTool, SyncColTrace), Exceptions: true}, SyncLeadEqual, eq(SyncColTrace), eq(SyncColTask, SyncColTool)},
		{SyncQuery{Equal: eq(SyncColChange)}, SyncLeadEqual, eq(SyncColChange), nil},
	} {
		kind, lead, rest := c.q.Lead()
		if kind != c.kind || !reflect.DeepEqual(lead, c.lead) || !reflect.DeepEqual(rest, c.rest) {
			t.Errorf("%+v: %d %v %v", c.q, kind, lead, rest)
		}
	}
	if f := SyncHealthFloor("2026-11-01T01:30:00Z"); f != "2026-11-01T00:30:00Z" || SyncHealthFloor("") != "" || SyncHealthFloor("soon") != "" {
		t.Errorf("floor %q", f)
	}
}
