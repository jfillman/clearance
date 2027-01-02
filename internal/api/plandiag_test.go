package api

import (
	"encoding/json"
	"fmt"
	"regexp"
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
	bound := regexp.MustCompile(`e\.seq (>=|<=|<) (\$\d+)`)
	variants := []struct {
		name string
		edit func(string) string
	}{
		{"as-is", func(s string) string { return s }},
		{"subselect", func(s string) string { return bound.ReplaceAllString(s, "e.seq $1 (SELECT $2::bigint)") }},
	}
	rows := func(sql string, args []any) string {
		r, err := conn.Query(bg, sql, args...)
		if err != nil {
			t.Fatal(err)
		}
		recs, err := pgx.CollectRows(r, func(r pgx.CollectableRow) (string, error) {
			var rec, a string
			err := r.Scan(&rec, &a)
			return rec + a, err
		})
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(recs, "\n")
	}
	h := time.Hour
	sweep := func(data string) {
		for _, w := range []struct {
			name     string
			from, to time.Time
		}{{"hour", mapNow.Add(-h), mapNow}, {"day", mapNow.Add(-24 * h), mapNow}, {"past day", mapNow.Add(-96 * h), mapNow.Add(-72 * h)}, {"week", mapNow.Add(-7 * 24 * h), mapNow}} {
			seq, err := rd.SeqBounds(bg, w.from, w.to)
			if err != nil {
				t.Fatal(err)
			}
			top := int64(99580)
			if seq.Ceiling != nil {
				top = *seq.Ceiling
			}
			afters := []int64{seq.Floor + 5, seq.Floor + 50, seq.Floor + 500}
			for i := int64(1); i <= 20; i++ {
				afters = append(afters, seq.Floor+(top-seq.Floor)*i/20)
			}
			for _, tool := range evidence.ObservedKinds {
				f := EvidenceFilter{Scope: scope, Tools: []string{tool}, Outcomes: OutcomesInclude, Slim: true, Since: evidence.ISO(w.from), Seq: seq}
				if tool == evidence.KindObservation || tool == evidence.KindHealth || tool == evidence.KindAuditGap {
					f.Until = evidence.ISO(w.to)
				}
				same := true
				for _, vr := range variants {
					used := map[string]int{}
					var blocks, worst, over float64
					for _, after := range afters {
						sql, args := evidenceSQL(f, v, collectPage, &after, false)
						edited := vr.edit(sql)
						if vr.name != "as-is" {
							if edited == sql {
								t.Fatalf("nothing changed: %s", sql)
							}
							same = same && rows(sql, args) == rows(edited, args)
						}
						p, got := run("ANALYZE, BUFFERS, ", edited, args, false)
						used[strings.TrimPrefix(got.Index, "clearance_evidence_")]++
						b := p.Hit + p.Read
						blocks, worst = blocks+b, max(worst, b)
						if b > 100+8*p.Rows {
							over++
						}
					}
					t.Logf("DIAG %-10s %-9s %-8s %-24s %v: blocks %.0f, worst page %.0f, pages over the limit %.0f, same rows %v", data, vr.name, w.name, tool, used, blocks, worst, over, same)
				}
			}
		}
	}
	sweep("one-scope")
	for _, d := range []struct {
		name string
		n    int
	}{{"1-in-50", 50}, {"1-in-5000", 5000}} {
		if _, err := conn.Exec(bg, fmt.Sprintf(`UPDATE clearance_evidence SET record = jsonb_set(record, '{scope}', to_jsonb('other-' || (seq %% 20))) WHERE seq %% %d <> 0 AND record->>'scope' = '%s'`, d.n, scope)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(bg, "VACUUM ANALYZE clearance_evidence"); err != nil {
			t.Fatal(err)
		}
		sweep(d.name)
	}
}
