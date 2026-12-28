package packet_test

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/verify"
)

const outsideWhy = evidence.NotTheSendersCluster + "the sender may not report for this cluster: recorded, not acted on"

// outsideReports are one report of each kind about chN of web/prod on hangar-prod.
func outsideReports(id, why string) []store.Event {
	mk := func(ts, tool string, extra map[string]any) store.Event {
		ev := gate(ts, tool, "web", "prod", map[string]any{"change": change(id, "web", "prod", "hangar-prod", 2, "cleared"), "agent": "coding-agent",
			"destination": map[string]any{"cluster": "hangar-prod", "environment": "prod"}, "caller": map[string]any{"provider": "argo-gate", "principal": "hangar-dev/agent"}})
		for k, v := range extra {
			ev[k] = v
		}
		if why != "" {
			ev["unattached"] = why
		}
		return ev
	}
	return []store.Event{
		mk("2026-11-03T10:00:00Z", "deploy.outcome", map[string]any{"outcome": map[string]any{"applied": false, "error": "it failed", "digests": map[string]any{"sha256": hexOf('c')}}}),
		mk("2026-11-03T10:01:00Z", "deploy.exception", map[string]any{"coverage": "out-of-band-detected", "exception": map[string]any{"kind": "out-of-band"}}),
		mk("2026-11-03T10:02:00Z", "deploy.degraded", map[string]any{"coverage": "coverage-unavailable",
			"outage": map[string]any{"from": "2026-11-03T09:00:00Z", "to": "2026-11-03T10:00:00Z"}}),
	}
}

// cleared is what the gate records of a waiting change when the clear ends its wait.
func cleared(about map[string]any) map[string]any {
	out, ch := maps.Clone(about), maps.Clone(about["change"].(map[string]any))
	ch["state"], out["change"] = "cleared", ch
	return out
}

// Reports from a sender that may not speak for the cluster are carried records in the coverage counts and in reports_not_counted, and
// nothing else of the packet reflects them. A packet without one has no such member and no such file.
func TestReportsFromOutsideTheClusterAreListedAndNotCounted(t *testing.T) {
	const id = "ch-00000000000000f6"
	build := func(view string, evs ...store.Event) (*packet.Result, *packet.Packet) {
		t.Helper()
		st := miniChain(t, healthFor("2026-10-09T00:00:00Z", "hangar-prod"))
		l := &labber{t: t, st: st}
		about := map[string]any{"change": change(id, "web", "prod", "hangar-prod", 2, "holding"), "subject": manifestSubject('b')}
		l.add(coreW, gate("2026-11-02T10:00:00Z", "deploy.request", "web", "prod", about))
		l.add(coreW, gate("2026-11-02T10:01:00Z", "deploy.clear", "web", "prod", cleared(about)))
		for _, ev := range evs {
			l.add(argoW, ev)
		}
		p := params(t)
		p.View = view
		res, err := packet.Build(bg, st, p)
		if err != nil {
			t.Fatal(err)
		}
		return res, res.Packet
	}
	said := func(pk *packet.Packet) string { // what the packet says happened
		ex := pk.Exceptions
		ex.Unverified = "" // it quotes the coverage totals, which do count the records
		return jsonOf(t, []any{pk.Changes, pk.HumanCleared, pk.AIIdentities, ex, pk.Policy, pk.Coverage.Degraded, pk.Observed})
	}
	plainRes, plain := build(packet.ViewPacket)
	if raw := jsonOf(t, plain); strings.Contains(raw, "reports_not_counted") {
		t.Error("a packet without such a report has the member")
	}
	if _, err := os.Stat(filepath.Join(written(t, plainRes), "csv", "reports-not-counted.csv")); !os.IsNotExist(err) {
		t.Errorf("a packet without such a report has the file: %v", err)
	}

	res, pk := build(packet.ViewPacket, outsideReports(id, outsideWhy)...)
	if a, b := said(plain), said(pk); a != b {
		t.Errorf("the packet reflects them:\n%s\n%s", a, b)
	}
	if pk.Changes[0].State != "cleared" || pk.Coverage.Total != plain.Coverage.Total+3 || len(pk.NotCounted) != 3 {
		t.Fatalf("state %s, %d records (without them %d), %d listed", pk.Changes[0].State, pk.Coverage.Total, plain.Coverage.Total, len(pk.NotCounted))
	}
	if n := pk.NotCounted[0]; n.Kind != "deploy.outcome" || n.Change != id || n.App != "web" || n.Env != "prod" || n.Cluster != "hangar-prod" ||
		n.Reporter.Name != "argo-gate" || n.Principal != "hangar-dev/agent" || n.Reason != outsideWhy {
		t.Errorf("%+v", n)
	}
	dir := written(t, res)
	csv, err := os.ReadFile(filepath.Join(dir, "csv", "reports-not-counted.csv"))
	if err != nil || strings.Count(string(csv), "\n") != 4 {
		t.Errorf("csv: %v\n%s", err, csv)
	}
	if rep := verify.Verify(dir, verify.Options{}); rep.Failed() {
		t.Errorf("the packet does not verify: %+v", rep.Checks)
	}

	_, inc := build(packet.ViewIncident, outsideReports(id, outsideWhy)...)
	marked := 0
	for _, e := range inc.Timeline {
		if strings.HasPrefix(e.Detail, "a report that does not count: ") {
			marked++
		}
	}
	if marked != 3 {
		b, _ := json.Marshal(inc.Timeline)
		t.Errorf("%d marked lines in the timeline: %s", marked, b)
	}

	// A reason that this release does not know is treated the same.
	if _, later := build(packet.ViewPacket, outsideReports(id, "a reason that a later core writes")...); said(later) != said(plain) || len(later.NotCounted) != 3 {
		t.Errorf("an unknown reason: %d listed\n%s", len(later.NotCounted), said(later))
	}

	// Not cleared, from its own destination: reflected, as before. So is one with no reason.
	for _, why := range []string{evidence.UnattachedState + "holding" + evidence.UnattachedNotCleared, ""} {
		if _, own := build(packet.ViewPacket, outsideReports(id, why)...); own.Changes[0].State == "cleared" || !own.Changes[0].Failed ||
			len(own.NotCounted) != 0 || len(own.Coverage.Degraded) == len(plain.Coverage.Degraded) {
			t.Errorf("%q: state %s, %d listed, degraded %v", why, own.Changes[0].State, len(own.NotCounted), own.Coverage.Degraded)
		}
	}
}

// hangar-dev's agent reports about its own destination and names a prod change. The prod change's row stays as it is, and the packet lists
// each report with its reason. An exception and an outage of hangar-dev stay in the exceptions: they are about hangar-dev.
func TestAReportOfAnotherDestinationDoesNotTouchTheChangeItNames(t *testing.T) {
	const id = "ch-00000000000000f6"
	build := func(why string, n int) *packet.Packet {
		t.Helper()
		st := miniChain(t, healthFor("2026-10-09T00:00:00Z", "hangar-prod"))
		l := &labber{t: t, st: st}
		about := map[string]any{"change": change(id, "web", "prod", "hangar-prod", 2, "holding"), "subject": manifestSubject('b')}
		l.add(coreW, gate("2026-11-02T10:00:00Z", "deploy.request", "web", "prod", about))
		l.add(coreW, gate("2026-11-02T10:01:00Z", "deploy.clear", "web", "prod", cleared(about)))
		for _, ev := range outsideReports(id, why)[:n] {
			ev["change"] = map[string]any{"id": id}
			ev["destination"] = map[string]any{"cluster": "hangar-dev", "environment": "dev"}
			l.add(argoW, ev)
		}
		l.add(coreW, gate("2026-11-04T10:01:00Z", "deploy.clear", "web", "prod", cleared(about)))
		res, err := packet.Build(bg, st, params(t))
		if err != nil {
			t.Fatal(err)
		}
		return res.Packet
	}
	plain := build("", 0)
	// The three reports lie before the last clearance, so its record is number 6 and not 3. Nothing else of the row may differ.
	moved := strings.NewReplacer(`"clear_seq":3,`, `"clear_seq":6,`, `"seqs":[1,2,3]`, `"seqs":[1,2,6]`)
	for _, why := range []string{"the outcome's " + evidence.NotTheChangesDestination + " (hangar-prod/prod, web): the outcome is recorded, not attached",
		"the report's " + evidence.NotTheChangesDestination + ": it is recorded, and the change stays as it is", evidence.UnattachedNoChange,
		evidence.UnattachedReportNoChange, evidence.UnattachedMalformedID, evidence.UnattachedPlan} {
		pk := build(why, 3)
		if len(plain.Changes) != 1 || len(pk.Changes) != 2 {
			t.Fatalf("%s: %d rows, want the change's and the outcome's own", why, len(pk.Changes))
		}
		if a, b := moved.Replace(jsonOf(t, plain.Changes[0])), jsonOf(t, pk.Changes[0]); a != b {
			t.Errorf("%s: the change's row moved:\n%s\n%s", why, a, b)
		}
		if own := pk.Changes[1]; own.ID != "seq-"+itoa(int(pk.NotCounted[0].Seq)) || own.Place != "hangar-dev" || own.Env != "dev" || own.Clear != nil {
			t.Errorf("%s: the outcome's own row is %+v", why, own)
		}
		if a, b := jsonOf(t, plain.AIIdentities), jsonOf(t, pk.AIIdentities); a != b {
			t.Errorf("%s: the agents moved:\n%s\n%s", why, a, b)
		}
		if len(pk.NotCounted) != 3 || pk.NotCounted[0].Reason != why || pk.NotCounted[0].Change != id || pk.NotCounted[0].Cluster != "hangar-dev" {
			t.Errorf("%s: listed %+v", why, pk.NotCounted)
		}
		if n := len(pk.Exceptions.Rows) - len(plain.Exceptions.Rows); n != 2 {
			t.Errorf("%s: %d exception rows of hangar-dev, want 2", why, n)
		}
		for _, r := range pk.Exceptions.Rows {
			if strings.Contains(r.Resolution, "re-cleared") {
				t.Errorf("%s: hangar-dev's exception is resolved by a clearance of the prod change: %+v", why, r)
			}
		}
	}
	// The outcome alone leaves no exception.
	if pk := build("the outcome's "+evidence.NotTheChangesDestination+" (hangar-prod/prod, web)", 1); len(pk.Exceptions.Rows) != len(plain.Exceptions.Rows) || len(pk.NotCounted) != 1 {
		t.Errorf("%d exceptions, %d listed", len(pk.Exceptions.Rows), len(pk.NotCounted))
	}
}

// An apply that names a change it is not of, or one that nobody knows, must not look better than an apply that names none: it was not
// cleared, and the assertion that says every apply was cleared counts it as failed.
func TestAnApplyWithAWrongChangeIDStillFailsClearedBeforeApply(t *testing.T) {
	const id = "ch-00000000000000f6"
	result := func(name, why string, applied bool) packet.Assertion {
		t.Helper()
		st := miniChain(t, healthFor("2026-10-09T00:00:00Z", "hangar-prod"))
		l := &labber{t: t, st: st}
		dest := map[string]any{"cluster": "hangar-prod", "environment": "prod"}
		about := map[string]any{"change": change(id, "web", "prod", "hangar-prod", 2, "holding"), "subject": manifestSubject('b'), "destination": dest}
		l.add(coreW, gate("2026-11-02T10:00:00Z", "deploy.request", "web", "prod", about))
		l.add(coreW, gate("2026-11-02T10:01:00Z", "deploy.clear", "web", "prod", cleared(about)))
		apply := map[string]any{"applied": true, "digests": map[string]any{"sha256": hexOf('b')}}
		l.add(argoW, gate("2026-11-02T10:05:00Z", "deploy.outcome", "web", "prod", map[string]any{"destination": dest, "outcome": apply, "change": map[string]any{"id": id}}))
		if name != "" {
			claim := map[string]any{"applied": applied, "digests": map[string]any{"sha256": hexOf('b')}}
			ev := gate("2026-11-03T10:00:00Z", "deploy.outcome", "web", "prod", map[string]any{"destination": dest, "outcome": claim, "change": map[string]any{"id": name}})
			if why != "" {
				ev["unattached"] = why
			}
			l.add(argoW, ev)
		}
		p := params(t)
		res, err := packet.Build(bg, st, p)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range res.Packet.Assertions {
			for _, a := range c.Assertions {
				if a.ID == "cc8.1-authorized-before-apply" {
					return a
				}
			}
		}
		t.Fatal("the packet has no cc8.1-authorized-before-apply")
		return packet.Assertion{}
	}
	plain := result("", "", true)
	if plain.Failed != 0 || plain.Population != 1 {
		t.Fatalf("with only the cleared change: %+v", plain)
	}
	for name, why := range map[string]string{"ch-0000000000000000": evidence.UnattachedNoChange, "not-an-id": evidence.UnattachedMalformedID} {
		if a := result(name, why, true); a.Failed != 1 || a.Status == "met" {
			t.Errorf("%s: %+v, want 1 failed", why, a)
		}
	}
	if plain.Status != "met" {
		t.Fatalf("the cases below show nothing: without them the assertion is %s", plain.Status)
	}
	// On no row at all: not counted as failed, and the assertion is not met either. It says how many there are and where.
	for _, why := range []string{evidence.NotTheSendersCluster + "recorded, not acted on", "a reason that a later core writes"} {
		a := result("ch-0000000000000000", why, true)
		if a.Status != "not-evidenced" || a.Failed != 0 || a.Population != plain.Population || a.Supported != plain.Supported || len(a.Seqs) != 1 ||
			!strings.Contains(a.Note, "1 deployment outcome(s)") || !strings.Contains(a.Note, "reports_not_counted") {
			t.Errorf("%s: %+v", why, a)
		}
		// One that says nothing was applied hides no apply.
		if a := result("ch-0000000000000000", why, false); jsonOf(t, a) != jsonOf(t, plain) {
			t.Errorf("%s, not applied: %+v", why, a)
		}
	}
}

// Each assertion that a report would have been in, had it counted, is no longer good and says why. A status that is not good stays, and so
// does every assertion that the report has nothing to do with.
func TestAReportThatDoesNotCountTakesTheGoodStatusOfItsAssertions(t *testing.T) {
	dest := map[string]any{"cluster": "hangar-prod", "environment": "prod"}
	build := func(bad bool, evs ...store.Event) *packet.Packet {
		t.Helper()
		st := miniChain(t, healthFor("2026-10-09T00:00:00Z", "hangar-prod"))
		l := &labber{t: t, st: st}
		about := map[string]any{"change": change("ch-00000000000000f6", "web", "prod", "hangar-prod", 2, "holding"), "subject": manifestSubject('b'), "destination": dest}
		l.add(coreW, gate("2026-11-02T10:00:00Z", "deploy.request", "web", "prod", about))
		l.add(coreW, gate("2026-11-02T10:01:00Z", "deploy.clear", "web", "prod", cleared(about)))
		l.add(coreMatchedW, gate("2026-11-02T10:05:00Z", "deploy.outcome", "web", "prod", map[string]any{"destination": dest, "matched": true,
			"change": map[string]any{"id": "ch-00000000000000f6"}, "outcome": map[string]any{"applied": true}}))
		if bad { // an apply that nobody cleared, which failed and was rolled back, and two exceptions that count
			l.add(argoW, gate("2026-11-02T11:00:00Z", "deploy.outcome", "web", "prod", map[string]any{"destination": dest, "change": map[string]any{"id": "ch-00000000000000f7"},
				"outcome": map[string]any{"applied": true, "health": "degraded", "rollback": map[string]any{"available": true, "used": true}}}))
			for _, kind := range []string{"out-of-band", "monitoring-protection"} {
				l.add(argoW, gate("2026-11-02T12:00:00Z", "deploy.exception", "web", "prod", map[string]any{"destination": dest, "coverage": "out-of-band-detected",
					"exception": map[string]any{"kind": kind}}))
			}
		}
		for _, ev := range evs {
			l.add(argoW, ev)
		}
		p := params(t)
		p.Scopes = []string{"hangar-prod"}
		res, err := packet.Build(bg, st, p)
		if err != nil {
			t.Fatal(err)
		}
		return res.Packet
	}
	assertions := func(pk *packet.Packet) map[string]packet.Assertion {
		out := map[string]packet.Assertion{}
		for _, c := range pk.Assertions {
			for _, a := range c.Assertions {
				out[a.Evaluator] = a
			}
		}
		return out
	}
	good, bad := build(false), build(true)
	for pk, want := range map[*packet.Packet]map[string]string{
		good: {"deploy-cleared-before-apply": "met", "outcome-matches-cleared": "met", "failures-rolled-back": "not-evidenced", "no-unauthorized-changes": "met",
			"monitoring-protected": "met", "exceptions-resolved": "not-evidenced"},
		bad: {"deploy-cleared-before-apply": "met-with-exceptions", "outcome-matches-cleared": "met-with-exceptions", "failures-rolled-back": "claimed-only",
			"no-unauthorized-changes": "not-met", "monitoring-protected": "not-met", "exceptions-resolved": "not-evidenced"},
	} {
		for e, status := range want {
			if a := assertions(pk)[e]; a.Status != status {
				t.Fatalf("the cases below show nothing: without the report %s is %q, want %q: %+v", e, a.Status, status, a)
			}
		}
	}
	if !strings.HasPrefix(good.Exceptions.Clean, "No exceptions detected") {
		t.Fatalf("without the report the list is not clean: %+v", good.Exceptions)
	}

	outcome := func(m map[string]any) map[string]any { return map[string]any{"outcome": m} }
	exception := func(kind string) map[string]any { return map[string]any{"exception": map[string]any{"kind": kind}} }
	for _, c := range []struct {
		name, tool string
		body       map[string]any
		of         []string // the assertions it takes the good status from
		clean      bool     // whether the exceptions list may still be called clean
	}{
		{"an apply", "deploy.outcome", outcome(map[string]any{"applied": true}), []string{"deploy-cleared-before-apply", "outcome-matches-cleared"}, true},
		{"it does not say", "deploy.outcome", outcome(map[string]any{}), []string{"deploy-cleared-before-apply", "outcome-matches-cleared"}, true},
		{"a failure, not applied", "deploy.outcome", outcome(map[string]any{"applied": false}), []string{"failures-rolled-back"}, true},
		{"an apply that failed", "deploy.outcome", outcome(map[string]any{"applied": true, "health": "degraded"}),
			[]string{"deploy-cleared-before-apply", "outcome-matches-cleared", "failures-rolled-back"}, true},
		{"out-of-band", "deploy.exception", exception("out-of-band"), []string{"no-unauthorized-changes"}, false},
		{"drift", "deploy.exception", exception("drift"), []string{"no-unauthorized-changes"}, false},
		{"monitoring", "deploy.exception", exception("monitoring-protection"), []string{"monitoring-protected"}, false},
		{"a refusal", "deploy.exception", exception("attempted-refused"), nil, false},
		{"an exemption", "deploy.exception", exception("gate-exemption"), nil, false},
		{"an outage", "deploy.degraded", map[string]any{"outage": map[string]any{"from": "2026-11-03T09:00:00Z", "to": "2026-11-03T10:00:00Z"}}, nil, false},
	} {
		for _, why := range []string{outsideWhy, "a reason that a later core writes"} {
			for _, plain := range []*packet.Packet{good, bad} {
				ev := gate("2026-11-03T10:00:00Z", c.tool, "web", "prod", map[string]any{"destination": dest, "unattached": why})
				for k, v := range c.body {
					ev[k] = v
				}
				pk := build(plain == bad, ev)
				if len(pk.NotCounted) != 1 {
					t.Fatalf("%s: %d listed", c.name, len(pk.NotCounted))
				}
				before, after := assertions(plain), assertions(pk)
				for e, a := range after {
					b := before[e]
					if !slices.Contains(c.of, e) {
						if e != "records-checkpointed" && jsonOf(t, a) != jsonOf(t, b) { // that one counts every carried record
							t.Errorf("%s, %s: %s moved:\n%+v\n%+v", c.name, why, e, b, a)
						}
						continue
					}
					want := b.Status
					if want == "met" || want == "met-with-exceptions" {
						want = "not-evidenced"
					}
					if a.Status != want || a.Population != b.Population || a.Supported != b.Supported || a.Failed != b.Failed || a.ClaimedOnly != b.ClaimedOnly {
						t.Errorf("%s, %s: %s was %+v and is %+v, want %s", c.name, why, e, b, a, want)
					}
					if len(a.Seqs) != len(b.Seqs)+1 || a.Seqs[len(a.Seqs)-1] != pk.NotCounted[0].Seq || !strings.HasPrefix(a.Note, b.Note+" 1 ") ||
						!strings.Contains(a.Note, "reports_not_counted") || strings.HasSuffix(a.Note, "so this assertion is not reported as met.") != (a.Status != b.Status) {
						t.Errorf("%s, %s: %s does not point at the report: %+v", c.name, why, e, a)
					}
				}
				if plain == bad {
					continue
				}
				if c.clean {
					if jsonOf(t, pk.Exceptions) != jsonOf(t, good.Exceptions) {
						t.Errorf("%s: the exceptions moved: %+v", c.name, pk.Exceptions)
					}
				} else if pdf := flat(packet.PDF(pk)); pk.Exceptions.Clean != "" || !strings.Contains(pk.Exceptions.Unverified, "1 report(s) of an exception or an outage") ||
					strings.Contains(pdf, "No exceptions detected") || !strings.Contains(pdf, "NOT A CLEAN LIST") {
					t.Errorf("%s: the empty list still reads as clean: %+v", c.name, pk.Exceptions)
				}
			}
		}
	}
}
