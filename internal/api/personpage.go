package api

import (
	"context"
	"fmt"
	"math"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/store/pg"
)

// A page of evidence for a person. The walk (evidenceSQL) reads the chain backwards and asks of each record whether the
// person may see it, so somebody who sees very little makes it read the whole chain. A page here is the walk over the
// newest pageWindow records only, which fills the page of a person who sees much. For the rest of a page that is not full
// it starts from the person: personTasksSQL finds the tasks the person opened first, and personPageSQL merges the records
// of those tasks, of the person's agents and apps, and those that name the person with no session, newest first. That
// reads what the person sees, however long the chain is.
//
// Who sees what is evidenceScope's condition, one branch of its OR for each source of the merge. A change to one is a
// change to both (TestPersonPagesAnswerAsTheWalkDoes compares them).

// The indexes that find a person's records (store/pg MapIndexes).
const (
	OpenPersonIndex = "clearance_evidence_open_person" // the session.open records that name a principal
	PersonIndex     = "clearance_evidence_person"      // the records with no session that name a person
	AgentIndex      = "clearance_evidence_agent"
	AppNameIndex    = "clearance_evidence_app_name"
	TaskIndex       = "clearance_evidence_task"
)

// pageWindow is how many records a page walks before it starts from the person: at most this many, and a look-up for each,
// are what a person who sees little pays for it. A person who sees a tenth of the chain fills a page of 100 in it.
const pageWindow = 1000

// maxPageSources is the most sources (tasks, agents, apps and the person) one page merges. The database plans an index
// scan for each, about 0.1 ms, so the time grows with them.
const maxPageSources = 1000

// pageSources is how many sources a page may merge on a chain of n records: the square root of n, and maxPageSources at
// most. With more, the walk goes on. A person with k tasks sees at least k records, so the walk reads about n/k
// records for each one that it finds, while the merge pays for each of the k: the two meet where k*k is about n.
func pageSources(n int64) int {
	return min(maxPageSources, int(math.Sqrt(float64(n))))
}

// indexedPrefix is how many characters of a principal, an agent or an app the indexes hold. A B-tree entry has a size
// limit, and a record whose name is too long for one would be refused when it is written. The whole name is compared
// as well, so two names with the same beginning are never taken for each other.
const indexedPrefix = 200

// named is the condition that field is the argument p, in the form its index serves.
func named(alias, field, p string) string {
	col := alias + ".record->>'" + field + "'"
	return fmt.Sprintf("left(%s, %d) = left(%s::text, %d) AND %s = %s", col, indexedPrefix, p, indexedPrefix, col, p)
}

// startsFromPerson is whether a read with this viewer and filter may use the merge. An auditor sees all, and a session
// reader has a scope of its own. A filter that an index of its own serves keeps the walk's statement, which then reads
// only the records that the filter names: one task, session, trace or business value, an observed scope (all coverage
// reads), an installation, the exceptions.
func startsFromPerson(v *Viewer, f EvidenceFilter) bool {
	if v.All() || v.SessionReader() || !strings.HasPrefix(v.Person, "user:") {
		return false
	}
	return f.Task == "" && f.Session == "" && f.Trace == "" && f.BusinessRef == "" && f.BusinessRefKey == "" &&
		f.Installation == "" && f.Scope == "" && f.Source == "" && f.Seq == nil && !f.Slim &&
		!f.Exceptions && f.Kind == "" && !in(ExceptionTools, f.Tool)
}

// personIndexes is whether every index that v's merge reads is built. Without one of them its source would scan the
// chain, so until then the page is one walk.
func (s *PG) personIndexes(ctx context.Context, v *Viewer) bool {
	return s.indexReady(ctx, SessionOpenIndex, &s.openIndex) &&
		s.indexReady(ctx, OpenPersonIndex, &s.openPersonIndex) &&
		s.indexReady(ctx, PersonIndex, &s.personIndex) &&
		s.indexReady(ctx, TaskIndex, &s.taskIndex) &&
		(len(v.Agents) == 0 || s.indexReady(ctx, AgentIndex, &s.agentIndex)) &&
		(len(v.Apps) == 0 || s.indexReady(ctx, AppNameIndex, &s.appNameIndex))
}

// personTasksSQL finds the tasks whose first session.open names the person. The tasks that the person opened at all are
// only the candidates: for each of them the first open of all is looked up, and that one decides. It steps from one
// task of the person to the next in the index, so how often they opened a task costs nothing. It takes at most
// maxTasks+1 steps. Past maxTasks it looks up nothing and says so (the first column).
func personTasksSQL(person string, maxTasks int) (string, []any) {
	next := func(after string) string {
		return "SELECT o.record->>'task_id' FROM clearance_evidence o " +
			"WHERE o.record->>'tool' = 'session.open' AND o.record->>'task_id' IS NOT NULL AND " + named("o", "principal", "$1") + after +
			" ORDER BY o.record->>'task_id' LIMIT 1"
	}
	return "WITH RECURSIVE mine(task, n) AS (SELECT (" + next("") + "), 1 " +
		"UNION ALL SELECT (" + next(" AND o.record->>'task_id' > m.task") + "), m.n + 1 FROM mine m WHERE m.task IS NOT NULL AND m.n <= $2::int), " +
		"few AS MATERIALIZED (SELECT count(task) <= $2::int AS ok FROM mine) " +
		"SELECT (SELECT ok FROM few), " +
		"ARRAY(SELECT t.task FROM (SELECT task FROM mine WHERE task IS NOT NULL AND (SELECT ok FROM few)) t " +
		"WHERE (SELECT o.record->>'principal' FROM clearance_evidence o WHERE o.record->>'tool' = 'session.open' " +
		"AND o.record->>'task_id' = t.task ORDER BY o.seq LIMIT 1) = $1)", []any{person, maxTasks}
}

// personPageSQL is one page of Evidence for a person whose tasks are tasks: newest seq first, seq < before.
//
// Each source is an index scan that gives its records newest first, and the database merges them and takes from each
// only what the page needs. DISTINCT ON keeps a record that two sources give once. The filter is outside of the merge on
// purpose: inside, a source with no record that matches would be read to its end, also when the others fill the page.
func personPageSQL(f EvidenceFilter, v *Viewer, limit int, before int64, tasks []string) (string, []any) {
	b := &q{}
	below := " AND e.seq < " + b.arg(before)
	var sources []string
	source := func(cond string) {
		sources = append(sources, "(SELECT e.seq, e.record, e.assurance FROM clearance_evidence e WHERE "+cond+below+" ORDER BY e.seq DESC)")
	}
	// The literal LIKE is the index's own predicate; startsFromPerson has checked that the person's name has this form.
	source("e.record->>'session' IS NULL AND e.record->>'principal' LIKE 'user:%' AND " + named("e", "principal", b.arg(v.Person)))
	for _, a := range v.Agents {
		source(named("e", "agent", b.arg(a)))
	}
	for _, a := range v.Apps {
		source(named("e", "app", b.arg(a)))
	}
	for _, t := range tasks {
		source("e.record->>'session' IS NOT NULL AND e.record->>'task_id' = " + b.arg(t))
	}
	b.evidenceFilter(f)
	return "SELECT e.record::text, e.assurance FROM (SELECT DISTINCT ON (u.seq) u.seq, u.record, u.assurance FROM (" +
		strings.Join(sources, " UNION ALL ") + ") u ORDER BY u.seq DESC) e WHERE " + b.sql() +
		" ORDER BY e.seq DESC LIMIT " + b.arg(limit), b.args
}

// queryer runs one statement of a page: a pg.Snapshot, and in a test one that also counts.
type queryer interface {
	InOrder(on bool) error
	Query(sql string, args ...any) (pgx.Rows, error)
}

// personPage is Evidence for a person. ok is false when the read is not one for it: then nothing was read. Its statements
// share one snapshot: a task opened between them would otherwise be in one part of the page and not in the other.
func (s *PG) personPage(ctx context.Context, f EvidenceFilter, v *Viewer, limit int, after *int64) (rs []Record, ok bool, err error) {
	if !startsFromPerson(v, f) || !s.personIndexes(ctx, v) {
		return nil, false, nil
	}
	err = s.R.Snapshot(ctx, func(sn *pg.Snapshot) (err error) {
		rs, _, err = pageForPerson(sn, f, v, limit, after, pageWindow)
		return err
	})
	return rs, true, err
}

// The ways a page for a person was made.
const (
	pageWalked = "walk"  // the window filled it, or reached the start of the chain
	pageMerged = "merge" // the window, then the merge
	pageLong   = "long walk"
)

// pageForPerson is personPage's statements, and how the page was made.
func pageForPerson(db queryer, f EvidenceFilter, v *Viewer, limit int, after *int64, window int64) ([]Record, string, error) {
	if err := db.InOrder(true); err != nil {
		return nil, "", err
	}
	var n int64 // the records of the chain: seq has no gaps
	if err := one(db, "SELECT COALESCE(max(seq), -1) + 1 FROM clearance_evidence", nil, &n); err != nil {
		return nil, "", err
	}
	top := n
	if after != nil {
		top = max(0, min(n, *after)) // after is the caller's: any number
	}
	read := func(sql string, args []any) ([]Record, error) {
		rows, err := db.Query(sql, args...)
		if err != nil {
			return nil, err
		}
		return scanRecords(rows)
	}
	floor := max(0, top-window)
	sql, args := walkSQL(f, v, limit, &top, &floor, true)
	page, err := read(sql, args)
	if err != nil || len(page) >= limit || floor == 0 {
		return page, pageWalked, err
	}
	// The rest of the page is below floor. The two parts have no record in common, and none lies between them.
	limit -= len(page)
	tasks, few, err := tasksOf(db, v, pageSources(n))
	if err != nil {
		return nil, "", err
	}
	made := pageMerged
	if few {
		sql, args = personPageSQL(f, v, limit, floor, tasks)
	} else {
		made = pageLong
		if err := db.InOrder(false); err != nil {
			return nil, "", err
		}
		sql, args = evidenceSQL(f, v, limit, &floor, true)
	}
	rest, err := read(sql, args)
	if err != nil {
		return nil, "", err
	}
	return append(page, rest...), made, nil
}

// tasksOf is v's tasks, when they and v's other sources are at most sources; else few is false.
func tasksOf(db queryer, v *Viewer, sources int) (tasks []string, few bool, err error) {
	maxTasks := sources - 1 - len(v.Agents) - len(v.Apps)
	if maxTasks < 0 {
		return nil, false, nil
	}
	sql, args := personTasksSQL(v.Person, maxTasks)
	err = one(db, sql, args, &few, &tasks)
	return tasks, few, err
}

// one reads the one row of a statement into dst.
func one(db queryer, sql string, args []any, dst ...any) error {
	rows, err := db.Query(sql, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := rows.Scan(dst...); err != nil {
			return fmt.Errorf("pg: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("pg: %w", err)
	}
	return nil
}
