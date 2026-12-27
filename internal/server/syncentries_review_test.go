package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/syncrecv"
)

// withStore serves the lab's core through a server whose store is wrapped, and points the lab at it.
func (l *syncLab) withStore(t *testing.T, wrap func(store.Store) store.Store, rc *syncrecv.Config, clock func() time.Time) {
	t.Helper()
	if clock == nil {
		clock = l.clock.now
	}
	srv, err := server.New(context.Background(), server.Options{Store: wrap(l.core.Store), Engine: l.core.Engine, Auth: core.DevAuthenticator(),
		Providers: l.core.Config.Providers, Version: "test", Clock: clock, Log: quiet, SyncReceive: rc})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	l.srv = ts
}

// A provider that lists audit.event twice is still an appender and nothing else: it cannot ask for a decision (CodeRabbit
// 4750174546), and an assurance provider cannot carry the route (4750174538).
func TestSyncAppenderOnlyIsNotEscapedByARepeatedKind(t *testing.T) {
	const dup = `[{"name":"twice","version":"1","principals":["site-1/twice"],"kinds":["audit.event","audit.event"],"routes":["sync.entries"]}]`
	ps, err := server.ParseProviders(dup)
	if err != nil {
		t.Fatal(err)
	}
	cfg := syncConfig(t, "", &syncrecv.Config{})
	cfg.Providers = append(cfg.Providers, ps...)
	c, err := core.Build(context.Background(), cfg, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	srv := httptest.NewServer(sizedHandler(t, c, c.Server.Handler()))
	t.Cleanup(srv.Close)
	f := &fixture{t: t, core: c, srv: srv}
	if a := f.do("POST", "/access/v1/evaluation", "site-1/twice", map[string]any{}); a.status != 403 {
		t.Errorf("a decision for an appender that lists the kind twice: %d", a.status)
	}
	if a := f.do("POST", "/v1/records", "site-1/twice", map[string]any{"provider": "twice", "kind": "session.open"}); a.status != 403 {
		t.Errorf("POST /v1/records: %d", a.status)
	}
	// A provider with a real extra grant is not appender-only, as before.
	const mixed = `[{"name":"mixed","version":"1","principals":["site-1/mixed"],"kinds":["audit.event","session.open"],"routes":["sync.entries"]}]`
	if _, err := server.ParseProviders(mixed); err != nil {
		t.Fatal(err)
	}
	const assurance = `[{"name":"auditor","version":"1","class":"assurance","routes":["sync.entries"],"keys":["x"]}]`
	if _, err := server.ParseProviders(assurance); err == nil || !strings.Contains(err.Error(), "no routes") {
		t.Errorf("an assurance provider with a route: %v", err)
	}
}

// Member names are exact: "Provider" is not "provider", although encoding/json would match it (4750174598).
func TestSyncEnvelopeNamesAreExact(t *testing.T) {
	l := newSyncLab(t, "", &syncrecv.Config{})
	for name, body := range map[string]string{
		"Provider": `{"Provider":"control-plane","entries":[` + mustMarshal(entry("k", "a.b")) + `]}`,
		"Entries":  `{"provider":"control-plane","Entries":[` + mustMarshal(entry("k", "a.b")) + `]}`,
		"ENTRIES":  `{"provider":"control-plane","ENTRIES":[]}`,
	} {
		a := l.post(appender, body)
		if a.status != 400 || a.json(t)["code"] != "invalid-request" {
			t.Errorf("%s: %d %s", name, a.status, a.raw)
		}
	}
	if n := l.tools()["audit.event"]; n != 0 {
		t.Fatalf("%d records", n)
	}
}

func mustMarshal(v any) string { b, _ := json.Marshal(v); return string(b) }

// An empty chain is representable: the first entry refused on a fresh core answers acked 0 with head seq -1 and the genesis
// hash, and that conforms to the published schema (4750174606).
func TestSyncAnEmptyChainHeadConformsToTheSchema(t *testing.T) {
	l := newSyncLab(t, "", &syncrecv.Config{})
	if len(l.records()) != 0 {
		t.Fatal("not a fresh core")
	}
	e := entry("k", "a.b")
	e["kind"] = "decision"
	a := l.send([]any{e})
	conforms(t, "entriesResponse", a.raw)
	head := a.json(t)["head"].(map[string]any)
	if a.status != 200 || head["seq"].(float64) != -1 || head["hash"] != strings.Repeat("0", 64) || a.json(t)["assurance"] != "not-recorded" {
		t.Fatalf("%d %s", a.status, a.raw)
	}
}

// What the caller chose never reaches the chain's refusal reason (4750174614): an unknown envelope member's name, a field
// name in an entry.
func TestSyncARefusalRecordCarriesNoRequestText(t *testing.T) {
	l := newSyncLab(t, "", &syncrecv.Config{})
	const secret = "zz_chosen_by_the_caller"
	l.post(appender, `{"provider":"control-plane","entries":[],"`+secret+`":1}`)
	e := entry("k", "a.b")
	e[secret+"_entry"] = 1
	l.send([]any{e})
	n := 0
	for _, r := range l.records() {
		if r["tool"] == server.ToolSyncRefused {
			n++
			if strings.Contains(mustMarshal(r), "zz_chosen") {
				t.Errorf("the record carries request text: %v", r)
			}
		}
	}
	if n != 2 {
		t.Fatalf("%d refusal records", n)
	}
}

// A declared body over the ceiling is the receiver's refusal: 413 with max_body, counted (4750174579).
func TestSyncADeclaredOversizeBodyIsTheReceiversRefusal(t *testing.T) {
	l := newSyncLab(t, "", &syncrecv.Config{})
	a := l.post(appender, strings.Repeat(" ", 5<<20))
	if a.status != 413 || a.json(t)["code"] != "too-large" || a.json(t)["max_body"].(float64) != float64(1<<20) {
		t.Fatalf("%d %.200s", a.status, a.raw)
	}
	conforms(t, "error", a.raw)
	if st := l.readyz().SyncReceive; st.Entries.Requests.TooLarge != 1 {
		t.Errorf("%+v", st)
	}
	// Not an appender: still refused before anything is said about sizes' limits it may not know.
	req, _ := http.NewRequest("POST", l.srv.URL+server.SyncEntriesPath, bytes.NewReader(bytes.Repeat([]byte(" "), 5<<20)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer site-1/stranger")
	resp, err := l.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Errorf("a stranger's oversize body: %d", resp.StatusCode)
	}
}

// A chunked body (no declared length) is charged to the byte budget as it is read, so a caller with none left has none of it
// read (CodeRabbit's body finding), and one with budget is served.
func TestSyncAChunkedBodyIsChargedWhileItIsRead(t *testing.T) {
	l := newSyncLab(t, "", &syncrecv.Config{MaxBody: 40000, BytesPerSecond: 1000, RequestsPerSecond: 100})
	chunked := func(body []byte) syncAnswer {
		req, _ := http.NewRequest("POST", l.srv.URL+server.SyncEntriesPath, io.NopCloser(bytes.NewReader(body)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+appender)
		if req.ContentLength > 0 {
			t.Fatal("the body has a declared length")
		}
		resp, err := l.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return syncAnswer{status: resp.StatusCode, header: resp.Header, raw: out}
	}
	one, _ := json.Marshal(map[string]any{"provider": provName, "entries": []any{entry("c-1", "a.b")}})
	if a := chunked(one); a.status != 200 {
		t.Fatalf("a chunked body within budget: %d %s", a.status, a.raw)
	}
	// Spend the rest of the bucket with a declared body, then a chunked one is refused with a Retry-After.
	l.send(bigEntries(4, "spend"))
	two, _ := json.Marshal(map[string]any{"provider": provName, "entries": bigEntries(2, "chunk")})
	a := chunked(two) // more than the budget left: refused while it is read, nothing stored
	if a.status != 429 || a.header.Get("Retry-After") == "" {
		t.Fatalf("a chunked body past the budget: %d %s", a.status, a.raw)
	}
	if n := l.tools()["audit.event"]; n != 5 {
		t.Fatalf("%d records", n)
	}
}

func bigEntries(n int, prefix string) []any {
	var out []any
	for i := 0; i < n; i++ {
		e := entry(fmt.Sprintf("%s-%d", prefix, i), "a.b")
		d := map[string]any{}
		for j := 0; j < 16; j++ {
			d[fmt.Sprintf("k%d", j)] = strings.Repeat("x", 500)
		}
		e["record"].(map[string]any)["detail"] = d
		out = append(out, e)
	}
	return out
}

// stepClock moves 10s on every reading, so the time a handler samples at its start is older than the time it samples when it
// charges the bytes.
type stepClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *stepClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(10 * time.Second)
	return c.t
}

// The byte bucket is charged at the time of the charge, not the request's start (4750174591): the same request that a
// start-time charge would refuse is admitted.
func TestSyncBytesAreChargedAtTheTimeOfTheCharge(t *testing.T) {
	l := newSyncLab(t, "", &syncrecv.Config{MaxBody: 40000, BytesPerSecond: 1000, RequestsPerSecond: 100})
	clk := &stepClock{t: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	l.withStore(t, func(s store.Store) store.Store { return s }, &syncrecv.Config{MaxBody: 40000, BytesPerSecond: 1000, RequestsPerSecond: 100}, clk.now)
	a, b := bigEntries(4, "a"), bigEntries(2, "b")
	sa, sb := len(mustMarshal(map[string]any{"provider": provName, "entries": a})), len(mustMarshal(map[string]any{"provider": provName, "entries": b}))
	if 40000-sa+10000 >= sb || 40000-sa+20000 < sb {
		t.Fatalf("the sizes %d and %d do not separate the two clocks", sa, sb)
	}
	if r := l.send(a); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if r := l.send(b); r.status != 200 {
		t.Fatalf("the second request was refused on a start-time clock: %d %s", r.status, r.raw)
	}
}

// The principal table does not hand out a fresh budget (limiter tests are in internal/syncrecv); and a refused new principal
// still gets a usable answer here: 429 with Retry-After.

// If the head cannot be read after the commit, the answer's head is the transaction's own and is never older than a record it
// acks (4750174611).
type headDown struct{ store.Store }

func (headDown) Head(context.Context) (int64, string, error) {
	return 0, "", fmt.Errorf("the read failed")
}

func TestSyncTheHeadIsNeverOlderThanAnAckedRecord(t *testing.T) {
	l := newSyncLab(t, "", &syncrecv.Config{})
	if a := l.send([]any{entry("held", "a.b")}); a.status != 200 {
		t.Fatal(a.status)
	}
	l.withStore(t, func(s store.Store) store.Store { return headDown{s} }, &syncrecv.Config{}, nil)
	a := l.send([]any{entry("new-1", "a.b"), entry("new-2", "a.b"), entry("held", "a.b")})
	conforms(t, "entriesResponse", a.raw)
	m := a.json(t)
	es := m["entries"].([]any)
	if a.status != 200 || len(es) != 3 {
		t.Fatalf("%d %s", a.status, a.raw)
	}
	maxSeq := 0.0
	for _, e := range es {
		if s := e.(map[string]any)["seq"].(float64); s > maxSeq {
			maxSeq = s
		}
	}
	head := m["head"].(map[string]any)
	if head["seq"].(float64) < maxSeq {
		t.Fatalf("head %v is older than an acked record at %v", head, maxSeq)
	}
	recs := l.records()
	if got := recs[len(recs)-1]["hash"]; head["hash"] != got || head["seq"].(float64) != float64(len(recs)-1) {
		t.Errorf("head %v, chain head %v", head, got)
	}
}

// A receiver that is refused at construction starts nothing: New resolves its setting first (4750174576).
func TestSyncARefusedReceiverSettingLeavesNothingRunning(t *testing.T) {
	l := newSyncLab(t, "", nil)
	_, err := server.New(context.Background(), server.Options{Store: l.core.Store, Engine: l.core.Engine, Auth: core.DevAuthenticator(),
		Providers: l.core.Config.Providers, Version: "test", Log: quiet, SyncReceive: &syncrecv.Config{MaxBody: 100}})
	if err == nil {
		t.Fatal("a body limit under one entry was accepted")
	}
}
