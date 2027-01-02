package api

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store/pg"
)

type diagNode struct {
	Index   string     `json:"Index Name"`
	Cost    float64    `json:"Total Cost"`
	Est     float64    `json:"Plan Rows"`
	Rows    float64    `json:"Actual Rows"`
	Removed float64    `json:"Rows Removed by Filter"`
	Hit     float64    `json:"Shared Hit Blocks"`
	Read    float64    `json:"Shared Read Blocks"`
	Ms      float64    `json:"Actual Total Time"`
	Plans   []diagNode `json:"Plans"`
}

func (n diagNode) scan() diagNode {
	if n.Index != "" {
		return n
	}
	for _, c := range n.Plans {
		if s := c.scan(); s.Index != "" {
			return s
		}
	}
	return diagNode{}
}

// Which index a page of each kind gets, as the cursor goes back through the last day, and what it costs to read.
func TestPlanDiag(t *testing.T) {
	dsn := newDB(t)
	st, err := pg.Open(bg, dsn, pg.Options{Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.BuildIndexes(bg); err != nil {
		t.Fatal(err)
	}
	st.Close()
	const scope = "scope-busy"
	seedBusyScope(t, dsn, scope, mapNow)
	rd := openReader(t, dsn)
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)
	v := &Viewer{Role: RoleAuditor, Person: "user:auditor"}
	run := func(opt, sql string, args []any, without bool) (top, scan diagNode) {
		tx, err := conn.Begin(bg)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(bg) //nolint:errcheck // always rolled back
		if without {
			if _, err := tx.Exec(bg, "ALTER TABLE clearance_evidence DROP CONSTRAINT clearance_evidence_pkey CASCADE"); err != nil {
				t.Fatal(err)
			}
		}
		var out []byte
		if err := tx.QueryRow(bg, "EXPLAIN ("+opt+"FORMAT JSON) "+sql, args...).Scan(&out); err != nil {
			t.Fatal(err)
		}
		var p []struct{ Plan diagNode }
		if err := json.Unmarshal(out, &p); err != nil {
			t.Fatal(err)
		}
		return p[0].Plan, p[0].Plan.scan()
	}
	sweep := func(name string) {
		for _, w := range []struct {
			name     string
			from, to time.Time
		}{{"day", mapNow.Add(-24 * time.Hour), mapNow}, {"week", mapNow.Add(-7 * 24 * time.Hour), mapNow}} {
			seq, err := rd.SeqBounds(bg, w.from, w.to)
			if err != nil {
				t.Fatal(err)
			}
			for _, tool := range []string{evidence.KindAssessment, evidence.KindObservation, evidence.KindResolution, evidence.KindAuditGap} {
				f := EvidenceFilter{Scope: scope, Tools: []string{tool}, Outcomes: OutcomesInclude, Slim: true, Since: evidence.ISO(w.from), Seq: seq}
				if tool == evidence.KindObservation || tool == evidence.KindAuditGap {
					f.Until = evidence.ISO(w.to)
				}
				step := (int64(99580) - seq.Floor) / 24
				for after := int64(99580); after > seq.Floor; after -= step {
					a := after
					sql, args := evidenceSQL(f, v, collectPage, &a, false)
					top, got := run("", sql, args, false)
					wTop, other := run("", sql, args, true)
					at, as := run("ANALYZE, BUFFERS, ", sql, args, false)
					bt, bs := run("ANALYZE, BUFFERS, ", sql, args, true)
					t.Logf("DIAG %s %s %s after %d (range %d): %s cost %.0f est %.0f | no pkey: %s cost %.0f | real: %.0f rows, %.0f removed, %.0f blocks, %.1f ms | no pkey: %.0f rows, %.0f removed, %.0f blocks, %.1f ms",
						name, w.name, tool, after, after-seq.Floor, got.Index, top.Cost, got.Est, other.Index, wTop.Cost,
						as.Rows, as.Removed, at.Hit+at.Read, at.Ms, bs.Rows, bs.Removed, bt.Hit+bt.Read, bt.Ms)
				}
			}
		}
	}
	sweep("one-scope")
	// The scope has one record in 50, the others belong to 20 more scopes.
	if _, err := conn.Exec(bg, `UPDATE clearance_evidence SET record = jsonb_set(record, '{scope}', to_jsonb('other-' || (seq % 20))) WHERE seq % 50 <> 0`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(bg, "VACUUM ANALYZE clearance_evidence"); err != nil {
		t.Fatal(err)
	}
	sweep("one-in-50")
}
