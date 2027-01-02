package api

import (
	"encoding/json"
	"strings"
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
	inList := "e.record->>'tool' IN ('" + strings.Join(pagedTools, "', '") + "')"
	ors := "(e.record->>'tool' = '" + strings.Join(pagedTools, "' OR e.record->>'tool' = '") + "')"
	variants := []struct {
		name string
		edit func(string) string
	}{
		{"as-is", func(s string) string { return s }},
		{"is-true", func(s string) string { return strings.Replace(s, inList, "("+inList+") IS TRUE", 1) }},
		{"or-list", func(s string) string { return strings.Replace(s, inList, ors, 1) }},
		{"ts-filter", func(s string) string {
			return strings.NewReplacer("e.record->>'ts' >=", `(e.record->>'ts') COLLATE "C" >=`, "e.record->>'ts' <", `(e.record->>'ts') COLLATE "C" <`).Replace(s)
		}},
	}
	for _, w := range []struct {
		name     string
		from, to time.Time
	}{{"day", mapNow.Add(-24 * time.Hour), mapNow}, {"week", mapNow.Add(-7 * 24 * time.Hour), mapNow}, {"past day", mapNow.Add(-96 * time.Hour), mapNow.Add(-72 * time.Hour)}} {
		seq, err := rd.SeqBounds(bg, w.from, w.to)
		if err != nil {
			t.Fatal(err)
		}
		for _, vr := range variants {
			for _, tool := range []string{evidence.KindAssessment, evidence.KindObservation, evidence.KindResolution, evidence.KindAuditGap} {
				f := EvidenceFilter{Scope: scope, Tools: []string{tool}, Outcomes: OutcomesInclude, Slim: true, Since: evidence.ISO(w.from), Seq: seq}
				if tool == evidence.KindObservation || tool == evidence.KindAuditGap {
					f.Until = evidence.ISO(w.to)
				}
				top := int64(99580)
				if seq.Ceiling != nil {
					top = *seq.Ceiling
				}
				used := map[string]int{}
				var blocks, worst, removed, minCost, maxCost float64
				step := (top - seq.Floor) / 40
				for after := top; after > seq.Floor+step/2; after -= step {
					a := after
					sql, args := evidenceSQL(f, v, collectPage, &a, false)
					edited := vr.edit(sql)
					if vr.name != "as-is" && edited == sql {
						t.Fatalf("%s changed nothing: %s", vr.name, sql)
					}
					p, got := run("ANALYZE, BUFFERS, ", edited, args, false)
					used[strings.TrimPrefix(got.Index, "clearance_evidence_")]++
					b := p.Hit + p.Read
					blocks, worst, removed = blocks+b, max(worst, b), removed+got.Removed
					maxCost = max(maxCost, p.Cost)
					if minCost == 0 || p.Cost < minCost {
						minCost = p.Cost
					}
				}
				t.Logf("DIAG %-9s %-8s %-22s %v: cost %.0f to %.0f, blocks %.0f, worst page %.0f, removed %.0f", vr.name, w.name, tool, used, minCost, maxCost, blocks, worst, removed)
			}
		}
	}
}
