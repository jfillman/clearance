package store

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
)

// The index of a mirrored stream (SC-10, docs/sync.md): one narrow row per mirrored record, derived from the record and
// rebuildable from it, so a stream can be searched and its coverage read. The mirrored records themselves never change.

// MaxSyncIndexText is the longest member, in bytes, the index holds. A longer one is indexed as missing, so no record's
// content can make a batch fail, and a filter value over it could never match.
const MaxSyncIndexText = 512

// SyncIndexRow is one record's row. A nil member is one the record does not carry, that is not a string, or that the index
// cannot hold.
type SyncIndexRow struct {
	Seq int64
	// TS is "" for a record with no usable ts: it sorts as the oldest, and no since or until matches it.
	TS                                                          string
	Tool, Scope, Source, Session, TaskID, Agent, App, Principal *string
	Decision, Rule, Coverage, TraceID, ChangeID, ExceptionKind  *string
	// Exception is the predicate of clearance_evidence_exceptions, HealthAnchor that of clearance_evidence_health_ok.
	Exception, HealthAnchor bool
}

// indexText is v as the index holds it, nil when it cannot.
func indexText(v any) *string {
	s, ok := v.(string)
	if !ok || len(s) > MaxSyncIndexText || strings.ContainsRune(s, 0) || !utf8.ValidString(s) {
		return nil
	}
	return &s
}

// IndexSyncRecord maps a mirrored record to its index row. It never fails: a record it cannot read has a row with its seq
// alone, which the reads with no filter still find.
func IndexSyncRecord(r SyncRecord) SyncIndexRow {
	row := SyncIndexRow{Seq: r.Seq}
	v, err := canon.Parse(r.Raw)
	m, ok := v.(map[string]any)
	if err != nil || !ok {
		return row
	}
	in := func(obj, k string) any {
		o, _ := m[obj].(map[string]any)
		return o[k]
	}
	if ts := indexText(m["ts"]); ts != nil {
		row.TS = *ts
	}
	row.Tool, row.Scope, row.Source = indexText(m["tool"]), indexText(m["scope"]), indexText(in("source", "name"))
	row.Session, row.TaskID, row.Agent = indexText(m["session"]), indexText(m["task_id"]), indexText(m["agent"])
	row.App, row.Principal, row.Decision = indexText(m["app"]), indexText(m["principal"]), indexText(m["decision"])
	row.Rule, row.Coverage, row.TraceID = indexText(m["rule"]), indexText(m["coverage"]), indexText(m["trace_id"])
	row.ChangeID, row.ExceptionKind = indexText(in("change", "id")), indexText(in("exception", "kind"))
	switch m["tool"] {
	case "deploy.exception", "deploy.degraded", "breakglass.open", "breakglass.close":
		row.Exception = true
	case evidence.KindHealth:
		row.HealthAnchor = in("provider", "name") != evidence.CoreProviderName && in("health", "state") == "healthy"
	}
	row.Exception = row.Exception || m["coverage"] == "coverage-unavailable"
	return row
}

// The columns a SyncQuery compares for equality.
const (
	SyncColTool      = "tool"
	SyncColScope     = "scope"
	SyncColSource    = "source"
	SyncColSession   = "session"
	SyncColTask      = "task_id"
	SyncColAgent     = "agent"
	SyncColApp       = "app"
	SyncColPrincipal = "principal"
	SyncColDecision  = "decision"
	SyncColRule      = "rule"
	SyncColTrace     = "trace_id"
	SyncColChange    = "change_id"
	SyncColKind      = "exception_kind"
)

// text is the row's value of a SyncCol column.
func (r SyncIndexRow) text(col string) *string {
	switch col {
	case SyncColTool:
		return r.Tool
	case SyncColScope:
		return r.Scope
	case SyncColSource:
		return r.Source
	case SyncColSession:
		return r.Session
	case SyncColTask:
		return r.TaskID
	case SyncColAgent:
		return r.Agent
	case SyncColApp:
		return r.App
	case SyncColPrincipal:
		return r.Principal
	case SyncColDecision:
		return r.Decision
	case SyncColRule:
		return r.Rule
	case SyncColTrace:
		return r.TraceID
	case SyncColChange:
		return r.ChangeID
	case SyncColKind:
		return r.ExceptionKind
	}
	return nil
}

// SyncCond is one equality condition of a query.
type SyncCond struct{ Col, Value string }

// Match is whether the row satisfies every condition.
func (r SyncIndexRow) Match(conds []SyncCond) bool {
	for _, c := range conds {
		if v := r.text(c.Col); v == nil || *v != c.Value {
			return false
		}
	}
	return true
}

// SyncCursor is a place in a stream's records ordered by ts, then seq.
type SyncCursor struct {
	TS  string
	Seq int64
}

// SyncQuery is one page of a search; "" and the zero values are unset.
type SyncQuery struct {
	// Equal are the equality conditions, at most one per column.
	Equal []SyncCond
	// Coverage keeps the records whose coverage is one of these; Exceptions those of the packet's exceptions section.
	Coverage   []string
	Exceptions bool
	// Since and Until bound the record's ts, compared as text: since <= ts < until.
	Since, Until string
	// After is the last place read; the page starts below it.
	After *SyncCursor
	// Limit is the most records a page returns, Window the most rows of the one index it reads to find them.
	Limit, Window int
}

// SyncLead is the one index a query reads.
type SyncLead int

const (
	SyncLeadTS         SyncLead = iota // every record of the stream
	SyncLeadEqual                      // the equality conditions Lead returns
	SyncLeadExceptions                 // the exceptions
)

// syncLeadOrder is the order in which a query picks the condition that names its index: the fewest records first.
var syncLeadOrder = []string{SyncColTrace, SyncColSession, SyncColTask, SyncColChange}

// Lead splits the query's conditions into those of the one index it reads and the rest, which are tested on that index's
// rows. Scope alone has no index in ts order (scope and tool together do), so it is tested on every record's rows.
func (q SyncQuery) Lead() (kind SyncLead, lead, rest []SyncCond) {
	split := func(cols ...string) {
		for _, c := range q.Equal {
			if slices.Contains(cols, c.Col) {
				lead = append(lead, c)
			} else {
				rest = append(rest, c)
			}
		}
	}
	has := func(col string) bool {
		return slices.ContainsFunc(q.Equal, func(c SyncCond) bool { return c.Col == col })
	}
	for _, col := range syncLeadOrder {
		if has(col) {
			split(col)
			return SyncLeadEqual, lead, rest
		}
	}
	switch {
	case q.Exceptions:
		return SyncLeadExceptions, nil, q.Equal
	case has(SyncColTool) && has(SyncColScope):
		split(SyncColTool, SyncColScope)
		return SyncLeadEqual, lead, rest
	case has(SyncColTool):
		split(SyncColTool)
		return SyncLeadEqual, lead, rest
	}
	return SyncLeadTS, nil, q.Equal
}

// SyncHits is one page: the matching records' seqs, newest ts first, and where to read on (nil at the end). Next is set
// on a short or empty page that stopped at the query's Window.
type SyncHits struct {
	Seqs []int64
	Next *SyncCursor
}

// SyncHealthMargin is how far below a source's anchor SyncHealthBefore reads, in the records' ts: the own chain's look-back
// starts at the anchor's seq, and ts and seq may disagree by a little.
const SyncHealthMargin = time.Hour

// SyncHealthFloor is the ts a source's look-back starts at, given its anchor's: SyncHealthMargin before it, or "" (every
// record) when there is no anchor or its ts is no time.
func SyncHealthFloor(anchor string) string {
	t, err := time.Parse(time.RFC3339Nano, anchor)
	if err != nil {
		return ""
	}
	return evidence.ISO(t.Add(-SyncHealthMargin))
}

// SyncSearcher reads a mirrored stream through its index. st is the stream's row as SyncStream returned it: every read
// stops at its head, so the reads of one request see one stream. The caller checks SyncIndexed first: the others answer
// from the rows there are.
type SyncSearcher interface {
	// SyncIndexed is the seq below which every record is indexed; the index is level at st.HeadCount.
	SyncIndexed(ctx context.Context, st SyncStream) (int64, error)
	// SyncSearch is one page of the records matching q, newest ts first, then the highest seq.
	SyncSearch(ctx context.Context, st SyncStream, q SyncQuery) (SyncHits, error)
	// SyncRecordsAt are the records with these seqs, in the order given. A seq the stream does not hold is an error.
	SyncRecordsAt(ctx context.Context, id string, seqs []int64) ([]SyncRecord, error)
	// SyncScopes is up to limit scopes, sorted, with an observation or audit gap with since <= ts < until or a health
	// record with ts < until; cut says there may be more.
	SyncScopes(ctx context.Context, st SyncStream, since, until string, limit int) (scopes []string, cut bool, err error)
	// SyncHealthBefore is the seqs of the scope's health records with ts < before that a coverage statement needs: per
	// source, from SyncHealthFloor of the newest one its collector wrote as healthy, or all of them when there is none. At
	// most limit; cut says there were more. Any order.
	SyncHealthBefore(ctx context.Context, st SyncStream, scope, before string, limit int) (seqs []int64, cut bool, err error)
}
