package api

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
)

func (m *memStore) searcher() store.SyncSearcher { return m.syn.(store.SyncSearcher) }

func (m *memStore) SyncIndexed(ctx context.Context, st store.SyncStream) (int64, error) {
	return m.searcher().SyncIndexed(ctx, st)
}
func (m *memStore) SyncSearch(ctx context.Context, st store.SyncStream, q store.SyncQuery) (store.SyncHits, error) {
	return m.searcher().SyncSearch(ctx, st, q)
}
func (m *memStore) SyncRecordsAt(ctx context.Context, id string, seqs []int64) ([]store.SyncRecord, error) {
	return m.searcher().SyncRecordsAt(ctx, id, seqs)
}
func (m *memStore) SyncScopes(ctx context.Context, st store.SyncStream, since, until string, limit int) ([]string, bool, error) {
	return m.searcher().SyncScopes(ctx, st, since, until, limit)
}
func (m *memStore) SyncHealthBefore(ctx context.Context, st store.SyncStream, scope, before string, limit int) ([]int64, bool, error) {
	return m.searcher().SyncHealthBefore(ctx, st, scope, before, limit)
}

// mirrored is one stream to seed: the events another core sealed, from seq anchor on, the first attested of them (counted
// from seq 0) covered by a checkpoint. A stream is written in batches of 7, so its index is too.
type mirrored struct {
	id       string
	events   []store.Event
	anchor   int64
	attested int64
	diverged bool
	readers  []string
	owner    string // its principal (default ns/svc)
}

// sealed is the events as seed's writers seal them, continuing head.
func sealed(head evidence.Checkpoint, events []store.Event) ([]store.SyncRecord, error) {
	var out []store.SyncRecord
	for _, e := range events {
		w := evidence.Core("test")
		if name, ok := e["_provider"].(string); ok {
			e = store.Event(maps.Clone(e))
			delete(e, "_provider")
			w = evidence.Writer{Provider: evidence.Provider{Name: name, Version: "1"}, Verified: evidence.ProviderVerified}
		}
		rec, _, err := evidence.Seal(head, e, w)
		if err != nil {
			return nil, err
		}
		raw, err := canon.Canonical(rec)
		if err != nil {
			return nil, err
		}
		tool, _ := rec["tool"].(string)
		head = evidence.Checkpoint{Count: head.Count + 1, Head: rec["hash"].(string)}
		out = append(out, store.SyncRecord{Seq: head.Count - 1, Hash: head.Head, Tool: tool, Raw: raw})
	}
	return out, nil
}

func seedMirrored(streams ...mirrored) func(tx store.Tx) error {
	return func(tx store.Tx) error {
		sw := tx.(store.SyncWriter)
		for _, m := range streams {
			head := evidence.Start
			if m.anchor > 0 {
				head = evidence.Checkpoint{Count: m.anchor, Head: strings.Repeat("a", 64)}
			}
			owner := m.owner
			if owner == "" {
				owner = "ns/svc"
			}
			if err := sw.RegisterSyncStream(bg, store.SyncStream{ID: m.id, Origin: m.id + "-log", Principals: []string{owner}, Readers: m.readers,
				Binding: store.SyncBindingNone, AnchorCount: head.Count, AnchorHash: head.Head, AnchorFrontier: []string{}}); err != nil {
				return err
			}
			recs, err := sealed(head, m.events)
			if err != nil {
				return err
			}
			for len(recs) > 0 {
				b := recs[:min(7, len(recs))]
				recs = recs[len(b):]
				next := evidence.Checkpoint{Count: head.Count + int64(len(b)), Head: b[len(b)-1].Hash}
				if err := sw.AppendSyncBatch(bg, store.SyncBatch{Stream: m.id, WasCount: head.Count, WasHash: head.Head, Records: b,
					HeadCount: next.Count, HeadHash: next.Head, AttestedCount: min(m.attested, next.Count)}); err != nil {
					return err
				}
				head = next
			}
			if m.diverged {
				if err := sw.MarkSyncDiverged(bg, m.id); err != nil {
					return err
				}
			}
		}
		return nil
	}
}

// syncNow is the tests' clock, near the real one: the own chain bounds a window by when Postgres wrote the records.
var syncNow = time.Now().UTC().Truncate(time.Second)

func syncAt(o *Options) { o.Clock = func() time.Time { return syncNow } }

func ago(d time.Duration) string { return evidence.ISO(syncNow.Add(-d)) }

const syncTrace = "0af7651916cd43dd8448eb211c80319c"

// syncCorpus has records every filter tells apart, and two scopes a statement says much of.
func syncCorpus() []store.Event {
	collector := func(tool, scope, source, ts string, more map[string]any) store.Event {
		e := store.Event{"_provider": "observe-x", "ts": ts, "tool": tool, "scope": scope, "source": map[string]any{"name": source}}
		maps.Copy(e, more)
		return e
	}
	health := func(scope, source, state, ts string) store.Event {
		return collector("observation.health", scope, source, ts, map[string]any{"health": map[string]any{"state": state, "interval_seconds": 3600}})
	}
	obs := func(scope, source, api, ts string) store.Event {
		return collector("observation", scope, source, ts, map[string]any{"action": map[string]any{"api": api, "succeeded": true},
			"resource": map[string]any{"kind": "Widget", "name": "w"}, "integrity": map[string]any{"sourceVerified": true}, "state_change": map[string]any{"a": 1}})
	}
	out := []store.Event{
		health("aws:1", "trail", "healthy", ago(5*time.Hour)), health("aws:1", "trail", "degraded", ago(4*time.Hour)),
		health("aws:1", "trail", "healthy", ago(3*time.Hour)), health("aws:2", "audit", "blind", ago(6*time.Hour)),
		{"ts": ago(4 * time.Hour), "tool": "observation.health", "scope": "aws:2", "source": map[string]any{"name": "audit"},
			"health": map[string]any{"state": "blind"}},
		health("aws:1", "trail", "healthy", ago(110*time.Minute)), health("aws:2", "audit", "degraded", ago(100*time.Minute)),
	}
	first := int64(len(out)) // the seq of the first observation
	out = append(out, obs("aws:1", "trail", "RunWidget", ago(95*time.Minute)), obs("aws:1", "config", "StopWidget", ago(94*time.Minute)),
		obs("aws:2", "audit", "RunWidget", ago(93*time.Minute)),
		collector("assessment", "aws:1", "trail", ago(92*time.Minute), map[string]any{"about": map[string]any{"seq": first},
			"coverage": "authorized-and-verified", "tier": 1}),
		collector("resolution", "aws:1", "trail", ago(91*time.Minute), map[string]any{"about": map[string]any{"seq": first + 1},
			"resolution": map[string]any{"state": "resolved", "cause": "known", "by": "user:alice"}}),
		collector("observation.audit-gap", "aws:1", "trail", ago(90*time.Minute), map[string]any{"gap": map[string]any{"state": "open", "reason": "late"}}),
		collector("observation.audit-gap", "aws:1", "trail", ago(89*time.Minute), map[string]any{"gap": map[string]any{"state": "closed", "reason": "late"}}))
	for i := range 6 { // sessions, each a task; the ts of two records are equal, and one is out of order
		out = append(out, ev(map[string]any{"ts": ago(time.Duration(80-10*(i/2)) * time.Minute), "task_id": fmt.Sprintf("t-%d", i%3), "session": fmt.Sprintf("s-%d", i),
			"principal": fmt.Sprintf("user:p%d", i%2), "agent": fmt.Sprintf("agent-%d", i%2), "tool": "repo.pr.open", "app": fmt.Sprintf("app-%d", i%3)}))
	}
	return append(out,
		ev(map[string]any{"ts": ago(85 * time.Minute), "task_id": "t-1", "session": "s-1", "principal": "user:p1", "agent": "agent-1", "tool": "repo.pr.open",
			"decision": "deny", "rule": "R006", "trace_id": syncTrace}),
		ev(map[string]any{"ts": ago(30 * time.Minute), "tool": "tool.call", "coverage": "coverage-unavailable", "principal": "user:p0", "app": "app-1"}),
		ev(map[string]any{"ts": ago(29 * time.Minute), "tool": "deploy.exception", "app": "app-1", "change": map[string]any{"id": "c-1"},
			"exception": map[string]any{"kind": "drift"}}),
		ev(map[string]any{"ts": ago(28 * time.Minute), "tool": "deploy.exception", "app": "app-2", "exception": map[string]any{"kind": "out-of-band"}}),
		ev(map[string]any{"ts": ago(27 * time.Minute), "tool": "deploy.degraded", "app": "app-1", "change": map[string]any{"id": "c-1"}}))
}

func hashesOf(items []map[string]any) []string {
	out := []string{}
	for _, it := range items {
		out = append(out, fmt.Sprintf("%v %v", it["seq"], it["hash"]))
	}
	sort.Strings(out)
	return out
}

// searchAll reads a search to its end, whatever the pages.
func (h *harness) searchAll(id, q, token string) (out []map[string]any, pages int) {
	h.t.Helper()
	path := "/v1/sync/streams/" + id + "/evidence?" + q
	for next := ""; ; pages++ {
		p := path
		if next != "" {
			p += "&after=" + url.QueryEscape(next)
		}
		m := h.ok(p, token)
		out = append(out, items(m)...)
		if m["next"] == nil {
			return out, pages + 1
		}
		if m["next"] == next || pages > 1000 {
			h.t.Fatalf("%s does not advance past %q", path, next)
		}
		next = m["next"].(string)
	}
}

// One set of records, as the core's own chain and as a mirrored stream, answers every filter and every statement alike.
func TestAStreamAnswersAsTheOwnChainDoes(t *testing.T) {
	events := syncCorpus()
	each(t, world{events: events, syncSeed: seedMirrored(mirrored{id: "site-a", events: events, attested: int64(len(events))})}, func(t *testing.T, h *harness) {
		if h.dsn != "" { // the own chain finds a window by when each record was written: at its ts, as a core writes it
			conn, err := pgx.Connect(bg, h.dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close(bg)
			if _, err := conn.Exec(bg, `UPDATE clearance_evidence SET written_at = (record->>'ts')::timestamptz`); err != nil {
				t.Fatal(err)
			}
		}
		day := "since=" + ago(24*time.Hour)
		for _, c := range []struct{ stream, own string }{
			{"", "/v1/evidence?"}, {"task=t-1", "/v1/evidence?task=t-1"}, {"session=s-1", "/v1/evidence?session=s-1"},
			{"agent=agent-1", "/v1/evidence?agent=agent-1"}, {"tool=repo.pr.open", "/v1/evidence?tool=repo.pr.open"},
			{"principal=user:p0", "/v1/evidence?principal=user:p0"}, {"decision=deny", "/v1/evidence?decision=deny"},
			{"rule=R006", "/v1/evidence?rule=R006"}, {"app=app-1", "/v1/evidence?app=app-1"}, {"trace=" + syncTrace, "/v1/evidence?trace=" + syncTrace},
			{"coverage=coverage-unavailable", "/v1/evidence?coverage=coverage-unavailable"},
			{"coverage=coverage-unavailable,authorized-and-verified", "/v1/evidence?coverage=coverage-unavailable,authorized-and-verified"},
			{day, "/v1/evidence?" + day}, {"since=" + ago(90*time.Minute) + "&until=" + ago(60*time.Minute), "/v1/evidence?since=" + ago(90*time.Minute) + "&until=" + ago(60*time.Minute)},
			{"until=" + ago(90*time.Minute), "/v1/evidence?until=" + ago(90*time.Minute)},
			{"task=t-1&agent=agent-1&tool=repo.pr.open", "/v1/evidence?task=t-1&agent=agent-1&tool=repo.pr.open"},
			{"scope=aws:1&tool=observation", "/v1/observations?scope=aws:1"},
			{"scope=aws:1&source=config&tool=observation", "/v1/observations?scope=aws:1&source=config"},
			{"scope=aws:1&tool=assessment", "/v1/observations?scope=aws:1&kind=assessment"},
			{"scope=aws:1&tool=resolution", "/v1/observations?scope=aws:1&kind=resolution"},
			{"scope=aws:2&tool=observation.health", "/v1/observations/health?scope=aws:2"}, // aws:2 has no audit gap
			{"exceptions=only", "/v1/exceptions?"}, {"exceptions=only&kind=drift", "/v1/exceptions?kind=drift"},
			{"exceptions=only&app=app-1", "/v1/exceptions?app=app-1"}, {"exceptions=only&tool=deploy.degraded", "/v1/exceptions?tool=deploy.degraded"},
			{"exceptions=only&until=" + ago(28*time.Minute), "/v1/exceptions?until=" + ago(28*time.Minute)},
		} {
			own := items(h.ok(c.own+"&limit=200", "audit"))
			got, _ := h.searchAll("site-a", c.stream+"&limit=200", "svc")
			if len(own) == 0 || !reflect.DeepEqual(hashesOf(got), hashesOf(own)) {
				t.Errorf("%q: the stream has %v, the own chain %v", c.stream, hashesOf(got), hashesOf(own))
			}
		}
		var want []int64
		for i, e := range events {
			if c, ok := e["change"].(map[string]any); ok && c["id"] == "c-1" {
				want = append([]int64{int64(i)}, want...)
			}
		}
		got := h.ok("/v1/sync/streams/site-a/evidence?change=c-1", "svc")
		eqSeqs(t, "change", seqs(got), want...)
		if all, _ := h.searchAll("site-a", "scope=aws:1", "svc"); len(all) != 10 {
			t.Errorf("a scope of every kind: %d records", len(all))
		}
		if none := h.ok("/v1/sync/streams/site-a/evidence?agent=nobody", "svc"); len(items(none)) != 0 || none["next"] != nil {
			t.Errorf("a filter that matches nothing: %v", none)
		}

		for _, w := range []string{"", "&from=" + ago(2*time.Hour), "&from=" + ago(100*time.Minute) + "&to=" + ago(91*time.Minute), "&from=" + ago(210*time.Minute)} {
			for _, scope := range []string{"aws:1", "aws:2", "aws:3"} {
				own := h.ok("/v1/coverage?scope="+scope+w, "audit")
				got := h.ok("/v1/sync/streams/site-a/coverage?scope="+scope+w, "svc")
				if !reflect.DeepEqual(got["statement"], any(own)) {
					t.Errorf("coverage of %s%s:\nstream %v\nown    %v", scope, w, got["statement"], own)
				}
				if got["attested"] != (scope != "aws:3") { // aws:3 has no record, so nothing of it is attested
					t.Errorf("attested of %s%s: %v", scope, w, got["attested"])
				}
			}
			own := h.ok("/v1/coverage?names=only"+w, "audit")
			if got := h.ok("/v1/sync/streams/site-a/coverage?names=only"+w, "svc"); !reflect.DeepEqual(got["names"], any(own)) || len(own["scopes"].([]any)) != 2 {
				t.Errorf("names%s: stream %v, own %v", w, got["names"], own)
			}
		}
	}, syncAt)
}

// The order is ts, then seq, newest first, and a page that stops at its bound of index rows says where to read on, short or
// empty as it is.
func TestASearchPagesInOrderAndPastItsBound(t *testing.T) {
	events := syncCorpus()
	want := make([]int64, len(events))
	for i := range want {
		want[i] = int64(i)
	}
	ts := func(i int64) string { return events[i]["ts"].(string) }
	slices.SortFunc(want, func(a, b int64) int {
		if ts(a) != ts(b) {
			return strings.Compare(ts(b), ts(a))
		}
		return int(b - a)
	})
	defer func(n int) { syncPageRows = n }(syncPageRows)
	each(t, world{syncSeed: seedMirrored(mirrored{id: "site-a", events: events})}, func(t *testing.T, h *harness) {
		read := func(q string) ([]int64, int) {
			its, pages := h.searchAll("site-a", q, "svc")
			return seqs(map[string]any{"items": anys(its)}), pages
		}
		for _, bound := range []int{20_000, 3, 1} {
			syncPageRows = bound
			for _, limit := range []string{"1", "2", "5", "200"} {
				got, _ := read("limit=" + limit)
				eqSeqs(t, fmt.Sprintf("bound %d limit %s", bound, limit), got, want...)
			}
		}
		syncPageRows = 3
		first := h.ok("/v1/sync/streams/site-a/evidence?scope=aws:2", "svc")
		if len(items(first)) != 0 || first["next"] == nil {
			t.Errorf("a page that read its bound without a match: %v", first)
		}
		got, pages := read("scope=aws:2&source=audit")
		if len(got) != 4 || pages < len(events)/3 {
			t.Errorf("a rare match past the bound: %v in %d pages", got, pages)
		}
	}, syncAt)
}

func anys(in []map[string]any) []any {
	out := make([]any, len(in))
	for i, x := range in {
		out[i] = x
	}
	return out
}

// Records under the same seq, task and scope in the own chain and in two streams never appear in another's answers.
func TestStreamsAndTheOwnChainDoNotMix(t *testing.T) {
	of := func(who string) []store.Event {
		out := []store.Event{{"_provider": "observe-x", "ts": ago(2 * time.Hour), "tool": "observation.health", "scope": "aws:1", "principal": who,
			"source": map[string]any{"name": who}, "health": map[string]any{"state": "healthy", "interval_seconds": 86400}}}
		for range 3 {
			out = append(out, ev(map[string]any{"ts": ago(time.Hour), "task_id": "t", "session": "s", "principal": who, "tool": "observation", "scope": "aws:1",
				"source": map[string]any{"name": who}}))
		}
		return out
	}
	only := func(t *testing.T, what, who string, its []map[string]any) {
		t.Helper()
		if len(its) == 0 {
			t.Errorf("%s: nothing", what)
		}
		for _, it := range its {
			if it["principal"] != who {
				t.Errorf("%s holds a record of %v", what, it["principal"])
			}
		}
	}
	own := world{events: of("own")}
	both := world{events: of("own"), syncSeed: seedMirrored(mirrored{id: "site-a", events: of("a")}, mirrored{id: "site-b", events: of("b")})}
	paths := []string{"/v1/evidence?", "/v1/evidence?task=t", "/v1/evidence?session=s", "/v1/evidence/1", "/v1/evidence/counts?by=tool", "/v1/observations?scope=aws:1",
		"/v1/observations/health?scope=aws:1", "/v1/exceptions?", "/v1/coverage?scope=aws:1", "/v1/coverage?names=only", "/v1/evidence/verify"}
	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			before, after := newHarness(t, b, own, syncAt), newHarness(t, b, both, syncAt)
			for _, p := range paths {
				if x, y := before.get(p, "audit"), after.get(p, "audit"); x.status != 200 || string(x.body) != string(y.body) {
					t.Errorf("%s changed with streams held: %d %s\n%s", p, x.status, x.body, y.body)
				}
			}
			for id, who := range map[string]string{"site-a": "a", "site-b": "b"} {
				for _, q := range []string{"", "task=t", "session=s", "scope=aws:1", "scope=aws:1&tool=observation", "tool=observation"} {
					its, _ := after.searchAll(id, q, "svc")
					only(t, id+"?"+q, who, its)
				}
				m := after.ok("/v1/sync/streams/"+id+"/coverage?scope=aws:1", "svc")
				if s := fmt.Sprint(m["statement"].(map[string]any)["health"]); !strings.Contains(s, "source:"+who+" ") || strings.Count(s, "source:") != 1 {
					t.Errorf("%s: %s", id, s)
				}
				if m["stream"].(map[string]any)["id"] != id {
					t.Errorf("%s: %v", id, m["stream"])
				}
			}
		})
	}
}

// Both routes refuse everyone the stream does not name, before they read anything of it.
func TestStreamSearchRefusals(t *testing.T) {
	events := syncCorpus()
	each(t, world{syncSeed: seedMirrored(
		mirrored{id: "site-a", events: events, readers: []string{"user:carol", "hangar-prod/clearance-system/*"}},
		mirrored{id: "site-b", events: events, owner: "gateways/one", readers: []string{"user:erin"}},
	)}, func(t *testing.T, h *harness) {
		h.srv.opt.Access.Admins = []string{"user:alice"}
		for _, tail := range []string{"/evidence", "/coverage?scope=aws:1", "/coverage?names=only"} {
			a := "/v1/sync/streams/site-a" + tail
			for _, tok := range []string{"svc", "carol", "sync", "alice"} { // the principal, two readers, an admin
				h.status(t, 200, "GET", a, tok, "")
			}
			h.status(t, 401, "GET", a, "", "")
			for _, tok := range []string{"audit", "bob", "gw1", "erin", "gw2", "tower"} { // gw1 and erin may read site-b
				h.status(t, 403, "GET", a, tok, "")
			}
			h.status(t, 403, "GET", a, "tower", "user:carol") // a delegate is not the person it names
			// A reader reads and never writes: the api serves no write, whoever asks.
			for _, m := range []string{"POST", "PUT", "DELETE"} {
				if r := h.do(m, a, "carol", ""); r.status < 400 {
					t.Errorf("%s %s: %d", m, a, r.status)
				}
			}
			h.status(t, 403, "GET", "/v1/sync/streams/nope"+tail, "svc", "")
			h.status(t, 404, "GET", "/v1/sync/streams/nope"+tail, "alice", "")
		}
		h.status(t, 400, "GET", "/v1/evidence?stream=site-a", "audit", "")
		h.status(t, 403, "GET", "/v1/evidence", "gw2", "")
		h.status(t, 403, "GET", "/v1/evidence", "sync", "")
		long := strings.Repeat("x", store.MaxSyncIndexText)
		h.status(t, 200, "GET", "/v1/sync/streams/site-a/evidence?agent="+long, "svc", "")
		for _, q := range []string{"evidence?after=7", "evidence?after=x,y", "evidence?after=2026-11-01T00:00:00Z,-1", "evidence?after=2026-11-01T00:00:00Z,",
			"evidence?after=" + long + "x,1", "evidence?after=a%00,1", "evidence?kind=drift", "evidence?exceptions=only&kind=nope", "evidence?exceptions=all",
			"evidence?source=trail", "evidence?scope=a%20b", "evidence?agent=" + long + "x", "evidence?agent=a%00b", "evidence?agent=%ff", "evidence?trace=1",
			"evidence?coverage=x", "evidence?since=x", "evidence?limit=x", "evidence?stream=site-b", "evidence?task=a&task=b",
			"coverage", "coverage?from=" + ago(time.Hour), "coverage?names=all", "coverage?names=only&scope=aws:1", "coverage?scope=aws:1&from=x",
			"coverage?scope=aws:1&from=" + ago(100*24*time.Hour), "coverage?scope=a%20b"} {
			h.status(t, 400, "GET", "/v1/sync/streams/site-a/"+q, "svc", "")
		}
	}, syncAt)
}

// What a stream's state does to its answers: diverged is never clean, attested needs every record, an anchored stream starts
// at its first held record.
func TestStreamSearchStates(t *testing.T) {
	quiet := []store.Event{{"_provider": "observe-x", "ts": ago(30 * time.Hour), "tool": "observation.health", "scope": "aws:1", "source": map[string]any{"name": "trail"},
		"health": map[string]any{"state": "healthy", "interval_seconds": 86400}}, ev(map[string]any{"ts": ago(time.Hour), "session": "s", "tool": "session.open"}),
		{"_provider": "observe-x", "ts": ago(2 * time.Hour), "tool": "observation.health", "scope": "aws:1", "source": map[string]any{"name": "trail"},
			"health": map[string]any{"state": "healthy", "interval_seconds": 86400}}}
	each(t, world{syncSeed: seedMirrored(
		mirrored{id: "whole", events: quiet, attested: 3}, mirrored{id: "part", events: quiet, attested: 2},
		mirrored{id: "diverged", events: quiet, attested: 3, diverged: true}, mirrored{id: "anchored", events: quiet, anchor: 100, attested: 101},
		mirrored{id: "empty", anchor: 100},
	)}, func(t *testing.T, h *harness) {
		h.srv.covC.ttl = time.Minute // the cache tells the streams apart
		for range 2 {
			for id, want := range map[string]struct{ clean, attested, diverged bool }{"whole": {true, true, false}, "part": {true, false, false},
				"diverged": {false, true, true}, "anchored": {true, false, false}, "empty": {false, false, false}} {
				m := h.ok("/v1/sync/streams/"+id+"/coverage?scope=aws:1", "svc")
				st := m["statement"].(map[string]any)
				if st["clean"] != want.clean || m["attested"] != want.attested || m["stream"].(map[string]any)["diverged"] != want.diverged {
					t.Errorf("%s: %v", id, m)
				}
				if strings.Contains(st["text"].(string), "diverged") != want.diverged {
					t.Errorf("%s: %s", id, st["text"])
				}
			}
		}
		ref := h.ok("/v1/sync/streams/part/evidence", "svc")
		eqSeqs(t, "part", seqs(ref), 1, 2, 0)
		for i, want := range []string{"attested", "received", "attested"} {
			if items(ref)[i]["assurance"] != want {
				t.Errorf("item %d: %v", i, items(ref)[i]["assurance"])
			}
		}
		s := ref["stream"].(map[string]any)
		if s["id"] != "part" || s["origin"] != "part-log" || num(s["anchor_count"]) != 0 || num(s["head"].(map[string]any)["count"]) != 3 || num(s["attested_count"]) != 2 {
			t.Errorf("%v", s)
		}
		if d := h.ok("/v1/sync/streams/diverged/evidence", "svc"); len(items(d)) != 3 || d["stream"].(map[string]any)["diverged"] != true {
			t.Errorf("%v", d)
		}
		eqSeqs(t, "anchored", seqs(h.ok("/v1/sync/streams/anchored/evidence", "svc")), 101, 102, 100)
		eqSeqs(t, "empty", seqs(h.ok("/v1/sync/streams/empty/evidence", "svc")))
	}, syncAt)
}

// A record with a member the index cannot hold is stored as it was sent and found by its other members.
func TestHostileRecordsAreFoundByTheirOtherMembers(t *testing.T) {
	big := strings.Repeat("t", 4<<10)
	events := []store.Event{
		ev(map[string]any{"ts": ago(time.Hour), "task_id": big, "agent": "a0"}),
		ev(map[string]any{"ts": ago(time.Hour), "scope": 12, "tool": "observation", "agent": "a1"}),
		{"tool": "x", "agent": "a2"}, // no ts
		{"ts": strings.Repeat("9", 600), "tool": "x", "agent": "a3"},
		{"ts": "a,b", "tool": "x", "agent": "a4"}, // a comma in the cursor
	}
	want, err := sealed(evidence.Start, events)
	if err != nil {
		t.Fatal(err)
	}
	each(t, world{syncSeed: seedMirrored(mirrored{id: "site-a", events: events})}, func(t *testing.T, h *harness) {
		for i := range events {
			its, _ := h.searchAll("site-a", fmt.Sprintf("agent=a%d", i), "svc")
			if len(its) != 1 {
				t.Fatalf("a%d: %v", i, its)
			}
			delete(its[0], "assurance")
			if raw, err := canon.Canonical(its[0]); err != nil || string(raw) != string(want[i].Raw) {
				t.Errorf("a%d was changed: %v %s", i, err, raw)
			}
		}
		its, _ := h.searchAll("site-a", "limit=1", "svc")
		eqSeqs(t, "one a page, those with no ts last", seqs(map[string]any{"items": anys(its)}), 4, 1, 0, 3, 2)
		if none, _ := h.searchAll("site-a", "until="+ago(0), "svc"); len(none) != 2 {
			t.Errorf("a record with no ts matched a time: %v", none)
		}
		h.ok("/v1/sync/streams/site-a/coverage?names=only", "svc")
	}, syncAt)
}

// Until every record of a stream is indexed both routes answer 503 with Retry-After, and never from the part that is.
func TestBothRoutesWaitForTheIndex(t *testing.T) {
	events := syncCorpus()
	n := len(events)
	each(t, world{syncSeed: seedMirrored(mirrored{id: "site-a", events: events}, mirrored{id: "site-b", events: events})}, func(t *testing.T, h *harness) {
		// As if the last 5 records of site-a were taken by an older core.
		switch st := h.srv.opt.Store.(type) {
		case *memStore:
			m := st.syn.(*memory.Store)
			m.ForgetSyncIndex("site-a")
			if got := m.FillSyncIndex("site-a", n-5); got != n-5 {
				t.Fatalf("filled %d", got)
			}
		default:
			conn, err := pgx.Connect(bg, h.dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close(bg)
			for _, q := range []string{`DELETE FROM clearance_sync_index WHERE stream = 'site-a' AND seq >= $1`,
				`UPDATE clearance_sync_index_state SET indexed = $1 WHERE stream = 'site-a'`} {
				if _, err := conn.Exec(bg, q, n-5); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, tail := range []string{"/evidence", "/evidence?task=t-1", "/coverage?scope=aws:1", "/coverage?names=only"} {
			r := h.get("/v1/sync/streams/site-a"+tail, "svc")
			var body struct{ Error string }
			if err := json.Unmarshal(r.body, &body); err != nil || r.status != 503 || !strings.Contains(body.Error, fmt.Sprintf("%d of its %d records", n-5, n)) {
				t.Errorf("%s: %d %s", tail, r.status, r.body)
			}
			h.status(t, 200, "GET", "/v1/sync/streams/site-b"+tail, "svc", "")
			h.status(t, 403, "GET", "/v1/sync/streams/site-a"+tail, "bob", "") // the refusal comes first: it says nothing of the stream
		}
		h.status(t, 200, "GET", "/v1/sync/streams/site-a/records", "svc", "") // needs no index
		req := httptest.NewRequest("GET", "/v1/sync/streams/site-a/evidence", nil)
		req.Header.Set("Authorization", "Bearer svc")
		rec := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(rec, req)
		if rec.Code != 503 || rec.Header().Get("Retry-After") == "" {
			t.Errorf("%d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
		}
	}, syncAt)
}

// The cache is read after the access check: a reader who warmed it and is then removed is refused the same request, while
// the cached answer is still there for the principal.
func TestARemovedReaderGetsNoCachedCoverage(t *testing.T) {
	events := syncCorpus()
	each(t, world{syncSeed: seedMirrored(mirrored{id: "site-a", events: events, readers: []string{"user:carol"}})}, func(t *testing.T, h *harness) {
		h.srv.covC.ttl = time.Minute
		get := func(path, token string) *httptest.ResponseRecorder {
			req := httptest.NewRequest("GET", path, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			h.srv.Handler().ServeHTTP(rec, req)
			return rec
		}
		paths := []string{"/v1/sync/streams/site-a/coverage?scope=aws:1", "/v1/sync/streams/site-a/coverage?names=only"}
		for _, p := range paths {
			for range 2 {
				if r := get(p, "carol"); r.Code != 200 || !strings.HasPrefix(r.Header().Get("Cache-Control"), "private, max-age=") {
					t.Fatalf("%s: %d %q %s", p, r.Code, r.Header().Get("Cache-Control"), r.Body)
				}
			}
		}
		switch st := h.srv.opt.Store.(type) {
		case *memStore:
			if err := st.syn.(*memory.Store).Atomic(bg, func(tx store.Tx) error {
				return tx.(store.SyncWriter).ReplaceSyncRegistration(bg, "site-a", nil, []string{"ns/svc"}, nil)
			}); err != nil {
				t.Fatal(err)
			}
		default:
			conn, err := pgx.Connect(bg, h.dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close(bg)
			if _, err := conn.Exec(bg, `UPDATE clearance_sync_streams SET readers = NULL WHERE id = 'site-a'`); err != nil {
				t.Fatal(err)
			}
		}
		h.srv.opt.Clock = func() time.Time { return syncNow.Add(time.Second) } // so a cached answer says its age
		for _, p := range paths {
			if r := get(p, "carol"); r.Code != 403 {
				t.Errorf("%s by a removed reader: %d %s", p, r.Code, r.Body)
			}
			if r := get(p, "svc"); r.Code != 200 || r.Header().Get("Age") != "1" { // from the cache: it was warm all along
				t.Errorf("%s by the principal: %d, Age %q", p, r.Code, r.Header().Get("Age"))
			}
		}
	}, syncAt)
}
