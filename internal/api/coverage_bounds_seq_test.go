package api

// The seq bounds of a coverage statement's pages (Store.SeqBounds): the statement and its pages are the same records
// with them as without them, whatever order written_at is in inside the margin, and a scope with no observation in the window
// keeps its health and its gaps.

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/evidence"
)

func TestCoverageSeqBoundsLoseNoRecord(t *testing.T) {
	dsn := newDB(t)
	insertRaw(t, dsn, nil) // the schema
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)
	from := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)
	seq, about := int64(0), int64(-1) // about: the seq the next records are about (-1: the one before each)
	add := func(scope, kind string, ts, written time.Duration) {
		t.Helper()
		extra, of := `{}`, about
		if of < 0 {
			of = seq - 1
		}
		switch kind {
		case evidence.KindHealth:
			extra = `{"health": {"state": "healthy", "interval_seconds": 60, "checks": []}}`
		case evidence.KindAuditGap:
			extra = `{"gap": {"state": "degraded", "reason": "health-reported"}}`
		case evidence.KindAssessment, evidence.KindResolution, evidence.KindVerification:
			extra = fmt.Sprintf(`{"about": {"seq": %d}, "coverage": "authorized-and-verified", "resolution": {"state": "resolved"}}`, of)
		}
		if _, err := conn.Exec(bg, `INSERT INTO clearance_evidence (seq, hash, prev_hash, record, written_at)
			VALUES ($1::bigint, md5($1::text) || md5($1::text), md5(($1::bigint - 1)::text) || md5(($1::bigint - 1)::text),
			  jsonb_build_object('seq', $1::bigint, 'tool', $2::text, 'scope', $3::text, 'ts', $4::text, 'boundary', 'deployment',
			    'source', '{"name": "k8s"}'::jsonb, 'provider', '{"name": "collector"}'::jsonb) || $5::jsonb, $6)`,
			seq, kind, scope, evidence.ISO(from.Add(ts)), extra, from.Add(written)); err != nil {
			t.Fatal(err)
		}
		seq++
	}
	const m = time.Minute
	// Two days before the window, then nothing: the hour before it is quiet.
	add("busy", evidence.KindHealth, -48*time.Hour, -48*time.Hour)
	add("quiet", evidence.KindHealth, -48*time.Hour, -48*time.Hour)
	add("gone", evidence.KindHealth, -48*time.Hour, -48*time.Hour)
	firstInWindow := seq
	// Each kind, written before its ts and the later seq the earlier written_at: the record with the first written_at in
	// the margin is not the first of the window by seq.
	for i, k := range evidence.ObservedKinds {
		add("busy", k, time.Duration(i)*time.Second, -time.Duration(40+i)*m)
	}
	for _, k := range evidence.ObservedKinds {
		add("busy", k, -time.Second, m) // before the window, written in it
		add("busy", k, 10*m, 59*m)      // written late
		add("busy", k, 20*m, 5*m)       // out of order with the one before
		add("busy", k, 5*m, 20*m)       // ts out of order with seq
		add("busy", k, time.Hour, 59*m) // at the window's end, within an hour of the ones after it
		add("busy", k, 30*m, 30*m)
	}
	add("quiet", evidence.KindHealth, 2*m, 2*m)
	add("quiet", evidence.KindAuditGap, 3*m, 3*m)

	resolvedLater := seq
	add("later", evidence.KindObservation, 4*m, 4*m)

	// Around the window's end: after the last record of it by written_at, a later seq with an earlier written_at, so the
	// record with the last written_at before the margin's end is not the last of the window by seq.
	for i, k := range evidence.ObservedKinds {
		add("busy", k, 59*m, time.Duration(115-i)*m) // written late
		add("busy", k, 58*m, 10*m)                   // written early, the last seq
	}
	// After a quiet hour, the first record past the margin, and one more with the ts before it.
	lastInWindow := seq - 1
	add("busy", evidence.KindObservation, 5*time.Hour, 5*time.Hour)
	add("busy", evidence.KindObservation, 4*time.Hour, 6*time.Hour)
	// Long after the margin: what is said of an observation in the window still counts.
	about = resolvedLater
	for _, k := range []string{evidence.KindAssessment, evidence.KindResolution, evidence.KindVerification} {
		add("later", k, 7*time.Hour, 7*time.Hour)
	}
	rd := openReader(t, dsn)
	aud := &Viewer{Role: RoleAuditor}
	seqs, err := rd.SeqBounds(bg, from, to)
	if err != nil {
		t.Fatal(err)
	}
	if seqs.Floor != firstInWindow-1 || seqs.Ceiling == nil || *seqs.Ceiling != lastInWindow+1 {
		t.Fatalf("SeqBounds %+v, want %d and %d: the records just outside the margins", seqs, firstInWindow-1, lastInWindow+1)
	}
	for _, scope := range []string{"busy", "quiet"} {
		for _, kind := range evidence.ObservedKinds {
			for _, until := range []string{evidence.ISO(to), ""} {
				f := EvidenceFilter{Scope: scope, Tools: []string{kind}, Outcomes: OutcomesInclude, Slim: true, Since: evidence.ISO(from), Until: until}
				want, err := rd.Evidence(bg, f, aud, collectPage, nil)
				if err != nil {
					t.Fatal(err)
				}
				if scope == "busy" && len(want) < 5 {
					t.Fatalf("%s: %d records in the window; the test proves nothing", kind, len(want))
				}
				f.Seq = seqs
				got, err := rd.Evidence(bg, f, aud, collectPage, nil)
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("%s %s until %q: %d records within the bounds, want %d", scope, kind, until, len(got), len(want))
				}
			}
		}
	}

	// The margin itself: a health record with ts just before from and written after it (the database's clock ahead of the
	// core's) is still under HealthBefore's ceiling, in the per-source statement and in the one-pass one. The last healthy
	// record before from is that one, and with no margin the ceiling would be the first record written at or after from,
	// which has a lower seq.
	before := evidence.ISO(from)
	perSource := func() ([]Record, error) {
		sql, args := healthBeforeSQL(aud, "busy", before, false)
		return rd.records(bg, sql, args)
	}
	onePass := func() ([]Record, error) {
		sql, args := healthBeforeOnePassSQL(aud, "busy", before, false)
		return rd.records(bg, sql, args)
	}
	for name, read := range map[string]func() ([]Record, error){
		"HealthBefore": func() ([]Record, error) { return rd.HealthBefore(bg, aud, "busy", before) },
		"per-source":   perSource,
		"one-pass":     onePass,
	} {
		rs, err := read()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.ContainsFunc(rs, func(r Record) bool { return r["ts"] == evidence.ISO(from.Add(-time.Second)) }) {
			t.Errorf("%s: no record with ts a second before from, written a minute after it, among %d", name, len(rs))
		}
	}

	h := newHarness(t, backend{"floor", func(*testing.T, world) (Store, string) { return rd, dsn }}, world{},
		func(o *Options) { o.Clock = func() time.Time { return to } })
	for _, scope := range []string{"busy", "quiet", "gone"} {
		want, err := h.srv.statementWithin(bg, aud, scope, from, to, to, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := h.srv.statement(bg, aud, scope, from, to, to)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the statement within the bounds\n%+v\nwant\n%+v", scope, got, want)
		}
		if len(got.Health.Sources) != 1 {
			t.Errorf("%s: %d health sources, want 1", scope, len(got.Health.Sources))
		}
		if gaps := len(got.Blind.Gaps); scope == "quiet" && gaps != 1 {
			t.Errorf("quiet: %d audit gaps, want 1", gaps)
		}
	}

	// An observation in the window, assessed, resolved and verified hours after it and the margin: those reads have no end,
	// so the ceiling must not bound them.
	late, err := h.srv.statement(bg, aud, "later", from, to, to.Add(12*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if late.Cleared.Count != 1 || len(late.Cleared.Items) != 1 || late.Seen.Count != 0 {
		t.Errorf("assessed after the margin: %d cleared, %d not; want 1 and 0", late.Cleared.Count, late.Seen.Count)
	}
	for _, it := range append(late.Cleared.Items, late.Seen.Items...) {
		if it.Resolution == nil || *it.Resolution != "resolved" {
			t.Errorf("resolved after the margin: the observation shows as unresolved")
		}
		if it.VerifiedBy != "later" {
			t.Errorf("verified after the margin: verified by %q, want later", it.VerifiedBy)
		}
	}

	// A window after the last record: no page has a record, and the health before it is still read.
	later := from.Add(72 * time.Hour)
	st, err := h.srv.statement(bg, aud, "busy", later, later.Add(time.Hour), later.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if st.Integrity.Observations != 0 || len(st.Health.Sources) != 1 {
		t.Errorf("a window past the chain: %d observations, %d health sources; want 0 and 1", st.Integrity.Observations, len(st.Health.Sources))
	}
	// A window from before the chain reads from its first record.
	if n, err := rd.SeqBounds(bg, from.Add(-72*time.Hour), later); err != nil || n.Floor != 0 || n.Ceiling != nil {
		t.Errorf("SeqBounds around the chain: %+v, %v; want 0 and none", n, err)
	}
}
