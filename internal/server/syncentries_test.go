package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/jfillman/clearance/contract"
	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/syncrecv"
)

const (
	appender  = "site-1/event-sender"
	appender2 = "site-1/other-sender"
	provName  = "control-plane"
)

const syncProvidersJSON = `[{"name": "control-plane", "version": "0.1.0", "principals": ["site-1/event-sender"],
  "kinds": ["audit.event"], "routes": ["sync.entries"]},
 {"name": "other-sender", "version": "0.1.0", "principals": ["site-1/other-sender"], "kinds": ["audit.event"], "routes": ["sync.entries"]},
 {"name": "gateway", "version": "0.1.0", "principals": ["site-1/gateway"]}]`

// syncClock is a clock a test moves.
type syncClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *syncClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *syncClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type syncLab struct {
	*fixture
	clock *syncClock
}

func syncConfig(t testing.TB, dsn string, rc *syncrecv.Config) core.Config {
	cfg := config(t, dsn)
	ps, err := server.ParseProviders(syncProvidersJSON)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Providers = append(cfg.Providers, ps...)
	cfg.SyncReceive = rc
	return cfg
}

func newSyncLab(t *testing.T, dsn string, rc *syncrecv.Config) *syncLab {
	t.Helper()
	cfg := syncConfig(t, dsn, rc)
	clk := &syncClock{t: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	c, err := core.Build(context.Background(), cfg, clk.now, quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	if dsn == "" {
		t.Cleanup(func() { sizedOnce(t, c) })
	}
	srv := httptest.NewServer(sizedHandler(t, c, c.Server.Handler()))
	t.Cleanup(srv.Close)
	return &syncLab{fixture: &fixture{t: t, core: c, srv: srv}, clock: clk}
}

// entry is a valid audit.event entry with the key and an action.
func entry(key, action string) map[string]any {
	return map[string]any{"key": key, "kind": "audit.event", "ts": "2026-11-29T10:00:00Z",
		"record": map[string]any{"action": action, "actor": map[string]any{"type": "workload", "id": "event-sender"},
			"target": map[string]any{"type": "key", "id": "signing-1"}, "result": "ok", "detail": map[string]any{"reason": "scheduled"},
			"occurred_at": "2026-11-29T09:59:58Z"}}
}

func batch(n int, prefix string) []any {
	var out []any
	for i := 0; i < n; i++ {
		out = append(out, entry(fmt.Sprintf("%s/%d", prefix, i), "key.rotated"))
	}
	return out
}

type syncAnswer struct {
	status int
	header http.Header
	raw    []byte
}

func (a syncAnswer) json(t testing.TB) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(a.raw, &m); err != nil {
		t.Fatalf("not JSON (%d): %s", a.status, a.raw)
	}
	return m
}

func (l *syncLab) post(token string, body any) syncAnswer {
	l.t.Helper()
	return l.postType(token, "application/json", body)
}

func (l *syncLab) postType(token, ctype string, body any) syncAnswer {
	l.t.Helper()
	var raw []byte
	switch b := body.(type) {
	case []byte:
		raw = b
	case string:
		raw = []byte(b)
	default:
		var err error
		if raw, err = json.Marshal(b); err != nil {
			l.t.Fatal(err)
		}
	}
	req, err := http.NewRequest("POST", l.srv.URL+server.SyncEntriesPath, bytes.NewReader(raw))
	if err != nil {
		l.t.Fatal(err)
	}
	req.Header.Set("Content-Type", ctype)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := l.srv.Client().Do(req)
	if err != nil {
		l.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return syncAnswer{status: resp.StatusCode, header: resp.Header, raw: out}
}

func (l *syncLab) send(entries []any) syncAnswer {
	return l.post(appender, map[string]any{"provider": provName, "entries": entries})
}

// conforms holds a body to its definition of contract/sync.schema.json.
func conforms(t testing.TB, def string, raw []byte) {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(contract.SyncV1))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	const url = "urn:clearance:schema:sync:v1"
	if err := c.AddResource(url, doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(url + "#/$defs/" + def)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(inst); err != nil {
		t.Errorf("%s does not conform to %s: %v\n%s", string(raw), def, err, raw)
	}
}

func (l *syncLab) tools() map[string]int {
	out := map[string]int{}
	for _, r := range l.records() {
		out[fmt.Sprint(r["tool"])]++
	}
	return out
}

func (l *syncLab) chainOK() {
	l.t.Helper()
	recs := l.records()
	if ok, bad := evidence.Verify(recs); !ok {
		l.t.Fatalf("the chain breaks at %d", bad)
	}
}

func ackedOf(t testing.TB, m map[string]any) (acked int, entries []any, stopped map[string]any) {
	t.Helper()
	a, _ := m["acked"].(float64)
	entries, _ = m["entries"].([]any)
	stopped, _ = m["stopped"].(map[string]any)
	return int(a), entries, stopped
}

// A batch of 100 appends 100 records and acks 100, with a chain that verifies; the same batch again acks 100 as duplicates
// and the chain does not grow.
func TestSyncBatchOf100AppendsAndAReplayChangesNothing(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newSyncLab(t, dsn, &syncrecv.Config{})
		b := batch(100, "site-1")
		a := l.send(b)
		if a.status != 200 {
			t.Fatalf("%d %s", a.status, a.raw)
		}
		conforms(t, "entriesResponse", a.raw)
		acked, entries, stopped := ackedOf(t, a.json(t))
		if acked != 100 || len(entries) != 100 || stopped != nil {
			t.Fatalf("acked %d, %d entries, stopped %v", acked, len(entries), stopped)
		}
		if got := l.tools()["audit.event"]; got != 100 {
			t.Fatalf("%d audit.event records", got)
		}
		l.chainOK()
		first := map[int][2]any{}
		for i, e := range entries {
			m := e.(map[string]any)
			if m["duplicate"] != false || int(m["index"].(float64)) != i {
				t.Fatalf("entry %d: %v", i, m)
			}
			first[i] = [2]any{m["seq"], m["hash"]}
		}
		head := a.json(t)["head"].(map[string]any)
		if head["seq"].(float64) != entries[99].(map[string]any)["seq"].(float64) || a.json(t)["assurance"] != "recorded-not-checkpointed" {
			t.Errorf("head %v assurance %v", head, a.json(t)["assurance"])
		}
		before := len(l.records())

		again := l.send(b)
		conforms(t, "entriesResponse", again.raw)
		acked, entries, stopped = ackedOf(t, again.json(t))
		if again.status != 200 || acked != 100 || stopped != nil {
			t.Fatalf("replay: %d acked %d stopped %v", again.status, acked, stopped)
		}
		for i, e := range entries {
			m := e.(map[string]any)
			if m["duplicate"] != true || m["seq"] != first[i][0] || m["hash"] != first[i][1] {
				t.Fatalf("replay entry %d: %v (first %v)", i, m, first[i])
			}
		}
		if after := len(l.records()); after != before {
			t.Fatalf("the replay grew the chain from %d to %d", before, after)
		}
		l.chainOK()
		// The record is what the contract says: tool, source, the claimed object, and the receive ts.
		rec := l.records()[0]
		src := rec["source"].(map[string]any)
		if rec["tool"] != "audit.event" || src["name"] != provName || src["event_id"] != "site-1/0" || src["sent_at"] != "2026-11-29T10:00:00Z" ||
			rec["ts"] != "2026-11-30T12:00:00Z" || rec["provider"].(map[string]any)["name"] != provName {
			t.Errorf("record %v", rec)
		}
		if _, ok := rec["audit"].(map[string]any); !ok {
			t.Errorf("no audit object: %v", rec)
		}
	})
}

// A batch whose 41st entry is invalid acks 40 and names index 40; nothing after it is stored. An unknown field in an entry
// is an entry-level refusal, never a batch-wide 400.
func TestSyncAnInvalidEntryStopsTheBatchAtItsIndex(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newSyncLab(t, dsn, &syncrecv.Config{})
		b := batch(60, "a")
		b[40].(map[string]any)["record"].(map[string]any)["result"] = "maybe"
		a := l.send(b)
		conforms(t, "entriesResponse", a.raw)
		acked, entries, stopped := ackedOf(t, a.json(t))
		if a.status != 200 || acked != 40 || len(entries) != 40 || stopped == nil || stopped["index"].(float64) != 40 ||
			stopped["code"] != "invalid-entry" || stopped["retryable"] != false {
			t.Fatalf("%d %s", a.status, a.raw)
		}
		if got := l.tools()["audit.event"]; got != 40 {
			t.Fatalf("%d records, want 40 (nothing after the bad entry is stored)", got)
		}
		l.chainOK()

		// An unknown field in one entry.
		c := batch(5, "b")
		c[3].(map[string]any)["extra"] = "x"
		a = l.send(c)
		acked, _, stopped = ackedOf(t, a.json(t))
		if a.status != 200 || acked != 3 || stopped == nil || stopped["index"].(float64) != 3 || stopped["code"] != "invalid-entry" {
			t.Fatalf("unknown field: %d %s", a.status, a.raw)
		}
		// So is an unknown field of the record, and a null entry.
		d := batch(3, "c")
		d[1].(map[string]any)["record"].(map[string]any)["decision"] = "allow"
		d[2] = nil
		a = l.send(d)
		acked, _, stopped = ackedOf(t, a.json(t))
		if acked != 1 || stopped["index"].(float64) != 1 || stopped["code"] != "invalid-entry" {
			t.Fatalf("a decision field: %s", a.raw)
		}
		// The same key twice in a batch is refused at the second.
		e := []any{entry("dup", "a.b"), entry("dup", "a.b")}
		a = l.send(e)
		acked, _, stopped = ackedOf(t, a.json(t))
		if acked != 1 || stopped["index"].(float64) != 1 || stopped["code"] != "invalid-entry" {
			t.Fatalf("a repeated key: %s", a.raw)
		}
	})
}

// A key held for another body is key-reused, at its index, and the entries before it are acked; nothing after it is stored.
func TestSyncAReusedKeyIsRefusedAndNothingAfterItIsStored(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newSyncLab(t, dsn, &syncrecv.Config{})
		if a := l.send([]any{entry("k-1", "key.rotated")}); a.status != 200 {
			t.Fatalf("%d %s", a.status, a.raw)
		}
		base := len(l.records())
		a := l.send([]any{entry("fresh", "key.rotated"), entry("k-1", "key.deleted"), entry("after", "key.rotated")})
		conforms(t, "entriesResponse", a.raw)
		acked, entries, stopped := ackedOf(t, a.json(t))
		if a.status != 200 || acked != 1 || stopped == nil || stopped["index"].(float64) != 1 || stopped["code"] != "key-reused" ||
			stopped["retryable"] != false || entries[0].(map[string]any)["duplicate"] != false {
			t.Fatalf("%d %s", a.status, a.raw)
		}
		if got := len(l.records()); got != base+1+1 { // the fresh entry, and the refusal record
			t.Fatalf("%d records after, %d before", got, base)
		}
		// A different sender's time is a different body, too.
		b := entry("k-1", "key.rotated")
		b["ts"] = "2026-11-29T10:00:01Z"
		a = l.send([]any{b})
		if _, _, st := ackedOf(t, a.json(t)); st == nil || st["code"] != "key-reused" {
			t.Fatalf("%s", a.raw)
		}
		// The same body again is a duplicate.
		a = l.send([]any{entry("k-1", "key.rotated")})
		if acked, es, st := ackedOf(t, a.json(t)); acked != 1 || st != nil || es[0].(map[string]any)["duplicate"] != true {
			t.Fatalf("%s", a.raw)
		}
		// The same key under another provider is another key: the scope is (provider, kind).
		a = l.post(appender2, map[string]any{"provider": "other-sender", "entries": []any{entry("k-1", "key.deleted")}})
		if acked, _, st := ackedOf(t, a.json(t)); a.status != 200 || acked != 1 || st != nil {
			t.Fatalf("%d %s", a.status, a.raw)
		}
		l.chainOK()
	})
}

// No kind but audit.event is accepted: not a decision, a clearance, an exception or an observation.
func TestSyncNoOtherKindIsAccepted(t *testing.T) {
	l := newSyncLab(t, "", &syncrecv.Config{})
	for _, kind := range []string{"session.open", "deploy.outcome", "deploy.exception", "federated.decision", "observation",
		"assessment", "resolution", "observation.health", "grc.push", "deploy.clear", "decision", "clearance", "sync.refused", ""} {
		e := entry("k-"+kind, "key.rotated")
		e["kind"] = kind
		a := l.send([]any{e})
		acked, _, stopped := ackedOf(t, a.json(t))
		if a.status != 200 || acked != 0 || stopped == nil || stopped["code"] != "kind-not-allowed" || stopped["retryable"] != false {
			t.Errorf("kind %q: %d %s", kind, a.status, a.raw)
		}
	}
	if n := l.tools()["audit.event"]; n != 0 {
		t.Fatalf("%d audit.event records", n)
	}
	for _, tool := range []string{"session.open", "deploy.outcome", "observation", "deploy.clear", "decision"} {
		if n := l.tools()[tool]; n != 0 {
			t.Errorf("%d %s records", n, tool)
		}
	}
}

// A caller with no token, one registered for another provider, one that is not an appender, and a provider that is an
// appender and nothing else asking for a decision: each is refused and writes nothing.
func TestSyncWhoMayAppend(t *testing.T) {
	l := newSyncLab(t, "", &syncrecv.Config{})
	base := len(l.records())
	body := map[string]any{"provider": provName, "entries": []any{entry("k", "a.b")}}
	for name, c := range map[string]struct {
		token string
		body  any
		want  int
	}{
		"no token":                       {"", body, 401},
		"another provider's appender":    {appender2, body, 403},
		"a provider that is no appender": {"site-1/gateway", body, 403},
		"nobody registered":              {"site-1/stranger", body, 403},
		"a person":                       {"user:admin", body, 403},
		"a provider that does not exist": {appender, map[string]any{"provider": "nobody", "entries": []any{entry("k", "a.b")}}, 403},
	} {
		a := l.post(c.token, c.body)
		if a.status != c.want {
			t.Errorf("%s: %d %s", name, a.status, a.raw)
		}
		if a.status != 200 {
			conforms(t, "error", a.raw)
		}
	}
	if got := len(l.records()); got != base {
		t.Fatalf("a refused caller wrote %d records", got-base)
	}
	// The appender is an appender and nothing else.
	if a := l.do("POST", "/v1/records", appender, map[string]any{"provider": provName, "kind": "session.open",
		"record": map[string]any{"session": "s", "task_id": "t", "principal": "p", "agent": "a", "result": "ok"}}); a.status != 403 {
		t.Errorf("POST /v1/records as an appender: %d", a.status)
	}
	if a := l.do("POST", "/access/v1/evaluation", appender, map[string]any{}); a.status != 403 {
		t.Errorf("POST /access/v1/evaluation as an appender: %d", a.status)
	}
	// And a gateway cannot append.
	if got := len(l.records()); got != base {
		t.Fatalf("wrote %d records", got-base)
	}
	if st := l.readyz().SyncReceive; st == nil || st.Entries.Requests.Forbidden < 5 || st.Entries.Requests.Unauthenticated != 1 {
		t.Errorf("counters %+v", st)
	}
}

type syncReady struct {
	SyncReceive *syncrecv.Status `json:"sync_receive"`
}

func (l *syncLab) readyz() syncReady {
	l.t.Helper()
	resp, err := l.srv.Client().Get(l.srv.URL + "/readyz")
	if err != nil {
		l.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out syncReady
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		l.t.Fatal(err)
	}
	return out
}

// Off by default: with no receiver configured the route is not there.
func TestSyncReceiverIsOffByDefault(t *testing.T) {
	l := newSyncLab(t, "", nil)
	a := l.send([]any{entry("k", "a.b")})
	if a.status != 404 {
		t.Fatalf("%d %s", a.status, a.raw)
	}
	if l.readyz().SyncReceive != nil {
		t.Error("/readyz reports a receiver")
	}
}

// Over its rate a caller gets 429 with a Retry-After that works: waiting that long is accepted again, and a 429 stores
// nothing.
func TestSyncOverRateIsRefusedWithARetryAfterThatWorks(t *testing.T) {
	l := newSyncLab(t, "", &syncrecv.Config{RequestsPerSecond: 2})
	one := []any{entry("k-0", "a.b")}
	for i := 0; i < 2; i++ {
		if a := l.send([]any{entry(fmt.Sprintf("k-%d", i), "a.b")}); a.status != 200 {
			t.Fatalf("%d: %d %s", i, a.status, a.raw)
		}
	}
	before := len(l.records())
	a := l.send(one)
	if a.status != 429 {
		t.Fatalf("%d %s", a.status, a.raw)
	}
	conforms(t, "error", a.raw)
	ra, err := strconv.Atoi(a.header.Get("Retry-After"))
	if err != nil || ra < 1 || int(a.json(t)["retry_after"].(float64)) != ra {
		t.Fatalf("Retry-After %q body %s", a.header.Get("Retry-After"), a.raw)
	}
	if len(l.records()) != before {
		t.Fatal("a 429 wrote")
	}
	// Waiting less than it said is still refused; waiting it out is accepted.
	l.clock.add(time.Duration(ra)*time.Second - time.Second)
	if ra > 1 {
		if a := l.send(one); a.status != 429 {
			t.Fatalf("too early: %d", a.status)
		}
	}
	l.clock.add(time.Second)
	if a := l.send(one); a.status != 200 {
		t.Fatalf("after Retry-After: %d %s", a.status, a.raw)
	}
	// Another principal has a budget of its own.
	if a := l.post(appender2, map[string]any{"provider": "other-sender", "entries": one}); a.status != 200 {
		t.Fatalf("another principal: %d %s", a.status, a.raw)
	}
	if st := l.readyz().SyncReceive; st.Entries.Requests.RateLimited < 1 {
		t.Errorf("%+v", st)
	}
}

// The byte rate is a bucket too, and a body at the limit is never refused for its size alone.
func TestSyncOverByteRateIsRefused(t *testing.T) {
	l := newSyncLab(t, "", &syncrecv.Config{MaxBody: 40000, BytesPerSecond: 1000, RequestsPerSecond: 100})
	big := func(key string) []any {
		e := entry(key, "a.b")
		d := map[string]any{}
		for i := 0; i < 16; i++ {
			d[fmt.Sprintf("k%d", i)] = strings.Repeat("x", 500)
		}
		e["record"].(map[string]any)["detail"] = d
		return []any{e}
	}
	if a := l.send(big("a")); a.status != 200 {
		t.Fatalf("%d %s", a.status, a.raw)
	}
	var limited syncAnswer
	for i := 0; i < 5 && limited.status != 429; i++ {
		limited = l.send(big(fmt.Sprintf("b%d", i)))
	}
	if limited.status != 429 || limited.header.Get("Retry-After") == "" {
		t.Fatalf("%d %s", limited.status, limited.raw)
	}
	ra, _ := strconv.Atoi(limited.header.Get("Retry-After"))
	l.clock.add(time.Duration(ra) * time.Second)
	if a := l.send(big("c")); a.status != 200 {
		t.Fatalf("after waiting %ds: %d %s", ra, a.status, a.raw)
	}
}

// slowStore holds a write until released, so a second request finds the writer busy.
type slowStore struct {
	store.Store
	enter   chan struct{}
	release chan struct{}
}

func (s *slowStore) Atomic(ctx context.Context, fn func(tx store.Tx) error) error {
	s.enter <- struct{}{}
	<-s.release
	return s.Store.Atomic(ctx, fn)
}

// Past the writer queue's depth a request is 429 with Retry-After, stores nothing, and the one in the queue completes.
func TestSyncAFullWriterQueueIsRefused(t *testing.T) {
	l := newSyncLab(t, "", &syncrecv.Config{MaxQueue: 1})
	slow := &slowStore{Store: l.core.Store, enter: make(chan struct{}, 4), release: make(chan struct{})}
	srv, err := server.New(context.Background(), server.Options{Store: slow, Engine: l.core.Engine, Auth: core.DevAuthenticator(),
		Providers: l.core.Config.Providers, Version: "test", Clock: l.clock.now, Log: quiet, SyncReceive: &syncrecv.Config{MaxQueue: 1}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	var once sync.Once
	release := func() { once.Do(func() { close(slow.release) }) }
	defer release() // runs before ts.Close, so a failed assertion cannot leave a handler blocked in the store
	post := func(key string) (int, string) {
		raw, _ := json.Marshal(map[string]any{"provider": provName, "entries": []any{entry(key, "a.b")}})
		req, _ := http.NewRequest("POST", ts.URL+server.SyncEntriesPath, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+appender)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Error(err)
			return 0, ""
		}
		defer resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Retry-After")
	}
	done := make(chan int, 1)
	go func() { c, _ := post("first"); done <- c }()
	<-slow.enter // the first request holds the only place, waiting for the writer
	code, ra := post("second")
	if code != 429 || ra != "1" {
		t.Fatalf("second: %d Retry-After %q", code, ra)
	}
	release()
	if c := <-done; c != 200 {
		t.Fatalf("first: %d", c)
	}
	if n := l.tools()["audit.event"]; n != 1 {
		t.Fatalf("%d records, want the first only", n)
	}
	if st := srv.SyncReceiveStatus(); st == nil || st.Entries.Requests.Busy != 1 || st.Queue.Depth != 0 || st.Queue.Limit != 1 {
		t.Errorf("%+v", st)
	}
}

// Batch-level refusals: each is a status and the error body, and none writes an audit.event.
func TestSyncBatchLevelRefusals(t *testing.T) {
	l := newSyncLab(t, "", &syncrecv.Config{MaxEntries: 3, MaxBody: 20000})
	post := func(ctype string, body any) syncAnswer { return l.postType(appender, ctype, body) }
	good := entry("k", "a.b")
	for name, c := range map[string]struct {
		ctype string
		body  any
		want  int
		code  string
	}{
		"not JSON":                  {"application/json", "{", 400, "invalid-request"},
		"an unknown envelope field": {"application/json", map[string]any{"provider": provName, "entries": []any{good}, "x": 1}, 400, "invalid-request"},
		"no entries":                {"application/json", map[string]any{"provider": provName, "entries": []any{}}, 400, "invalid-request"},
		"null entries":              {"application/json", map[string]any{"provider": provName, "entries": nil}, 400, "invalid-request"},
		"too many entries":          {"application/json", map[string]any{"provider": provName, "entries": []any{good, good, good, good}}, 400, "invalid-request"},
		"no provider":               {"application/json", map[string]any{"entries": []any{good}}, 400, "invalid-request"},
		"trailing data":             {"application/json", `{"provider":"control-plane","entries":[]} {}`, 400, "invalid-request"},
		"entries not a list":        {"application/json", `{"provider":"control-plane","entries":{}}`, 400, "invalid-request"},
		"over the body limit":       {"application/json", strings.Repeat(" ", 20001), 413, "too-large"},
		"not JSON by type":          {"text/plain", map[string]any{"provider": provName, "entries": []any{good}}, 415, ""},
		"no content type":           {"", map[string]any{"provider": provName, "entries": []any{good}}, 415, ""},
	} {
		a := post(c.ctype, c.body)
		if a.status != c.want {
			t.Errorf("%s: %d %s", name, a.status, a.raw)
			continue
		}
		conforms(t, "error", a.raw)
		if m := a.json(t); c.code != "" && m["code"] != c.code {
			t.Errorf("%s: code %v", name, m["code"])
		} else if c.want == 413 && int(m["max_body"].(float64)) != 20000 {
			t.Errorf("%s: max_body %v", name, m["max_body"])
		}
	}
	if n := l.tools()["audit.event"]; n != 0 {
		t.Fatalf("%d audit.event records", n)
	}
	// One record of the refusals, however many there were (the interval has not passed).
	if n := l.tools()[server.ToolSyncRefused]; n != 2 { // invalid-request and too-large
		t.Fatalf("%d sync.refused records, want 2: %v", n, l.tools())
	}
}

// A refusal of an authenticated appender is recorded at most once per (provider, code) per interval, naming the principal,
// and the repeats it left out are counted in the next record. A caller that wrote nothing is never recorded.
func TestSyncARefusalIsRecordedOncePerInterval(t *testing.T) {
	l := newSyncLab(t, "", &syncrecv.Config{RefusalInterval: time.Hour})
	bad := func() []any {
		b := batch(2, fmt.Sprintf("r%d", l.clock.now().UnixNano()))
		b[1].(map[string]any)["kind"] = "decision"
		return b
	}
	for i := 0; i < 5; i++ {
		if a := l.send(bad()); a.status != 200 {
			t.Fatal(a.status)
		}
		l.clock.add(time.Minute)
	}
	refused := func() []store.Record {
		var out []store.Record
		for _, r := range l.records() {
			if r["tool"] == server.ToolSyncRefused {
				out = append(out, r)
			}
		}
		return out
	}
	if got := refused(); len(got) != 1 {
		t.Fatalf("%d refusal records in the first hour", len(got))
	}
	r := refused()[0]
	sy := r["sync"].(map[string]any)
	if r["principal"] != appender || sy["provider"] != provName || sy["code"] != "kind-not-allowed" || fmt.Sprint(sy["index"]) != "1" ||
		fmt.Sprint(sy["suppressed"]) != "0" || sy["route"] != "entries" {
		t.Errorf("%v", r)
	}
	if v, _ := r["verified"].([]any); !syncHas(v, "principal") || !syncHas(v, "provider") || !syncHas(v, "ts") {
		t.Errorf("verified %v", r["verified"])
	}
	// A different code is a different record; an hour later the next refusal is recorded, counting the four left out.
	e := batch(1, "x")
	e[0].(map[string]any)["record"].(map[string]any)["result"] = "maybe"
	l.send(e)
	l.clock.add(time.Hour)
	l.send(bad())
	got := refused()
	if len(got) != 3 {
		t.Fatalf("%d refusal records", len(got))
	}
	if last := got[2]["sync"].(map[string]any); fmt.Sprint(last["suppressed"]) != "4" {
		t.Errorf("suppressed %v", last["suppressed"])
	}
	l.chainOK()
	if st := l.readyz().SyncReceive; st.RefusalRecords != 3 || st.RefusalsSuppressed != 4 {
		t.Errorf("%+v", st)
	}
}

func syncHas(v []any, s string) bool {
	for _, x := range v {
		if x == s {
			return true
		}
	}
	return false
}

// The counters have no per-entry label: the same status shape however many entries came, and batch sizes are summed.
func TestSyncCounters(t *testing.T) {
	l := newSyncLab(t, "", &syncrecv.Config{})
	l.send(batch(7, "a"))
	l.send(batch(3, "a")) // duplicates
	st := l.readyz().SyncReceive
	if st.Entries.Requests.OK != 2 || st.Entries.Acked != 10 || st.Entries.Duplicate != 3 || st.Entries.BatchSize.Max != 7 ||
		st.Entries.BatchSize.Last != 3 || st.Entries.BatchSize.Entries != 10 || st.Queue.Depth != 0 || st.Queue.Limit != 32 {
		t.Errorf("%+v", st)
	}
}

// -- crashes, on a real Postgres ---------------------------------------------------------------------------------------

// dropAfterCommit wraps the store: once armed, the first Atomic commits and then the response is lost (the connection is
// dropped, as it is when the process dies between the commit and the answer).
type dropAfterCommit struct {
	store.Store
	mu    sync.Mutex
	armed bool
	after func()
}

func (d *dropAfterCommit) arm() { d.mu.Lock(); d.armed = true; d.mu.Unlock() }

func (d *dropAfterCommit) Atomic(ctx context.Context, fn func(tx store.Tx) error) error {
	err := d.Store.Atomic(ctx, fn)
	d.mu.Lock()
	fire := d.armed && err == nil
	if fire {
		d.armed = false
	}
	d.mu.Unlock()
	if fire {
		d.after()
	}
	return err
}

// Idempotency under a lost response, in one process: the commit happens, the answer never arrives, and the retry finds the
// keys held. (The real process kill is TestSyncKillBetweenCommitAndResponse.)
func TestSyncALostResponseThenARetryLeavesOneRecordPerKey(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newSyncLab(t, dsn, &syncrecv.Config{})
		drop := &dropAfterCommit{Store: l.core.Store, after: func() { panic(http.ErrAbortHandler) }}
		srv, err := server.New(context.Background(), server.Options{Store: drop, Engine: l.core.Engine, Auth: core.DevAuthenticator(),
			Providers: l.core.Config.Providers, Version: "test", Clock: l.clock.now, Log: quiet, SyncReceive: &syncrecv.Config{}})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		raw, _ := json.Marshal(map[string]any{"provider": provName, "entries": batch(10, "lost")})
		send := func() (*http.Response, error) {
			req, _ := http.NewRequest("POST", ts.URL+server.SyncEntriesPath, bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+appender)
			return ts.Client().Do(req)
		}
		drop.arm()
		if resp, err := send(); err == nil {
			resp.Body.Close()
			t.Fatalf("the response arrived: %d", resp.StatusCode)
		}
		if n := l.tools()["audit.event"]; n != 10 {
			t.Fatalf("%d records after the lost response, want 10 (the commit happened)", n)
		}
		resp, err := send()
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		acked, entries, stopped := ackedOf(t, mustJSON(t, out))
		if resp.StatusCode != 200 || acked != 10 || stopped != nil {
			t.Fatalf("retry: %d %s", resp.StatusCode, out)
		}
		for _, e := range entries {
			if e.(map[string]any)["duplicate"] != true {
				t.Fatalf("retry entry %v", e)
			}
		}
		if n := l.tools()["audit.event"]; n != 10 {
			t.Fatalf("%d records after the retry, want 10", n)
		}
		l.chainOK()
	})
}

func mustJSON(t testing.TB, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("%s", raw)
	}
	return m
}

// A failed commit acks nothing, answers 503 with Retry-After and the store-unavailable code, and a retry stores each key once.
type failingStore struct {
	store.Store
	fail bool
}

func (f *failingStore) Atomic(ctx context.Context, fn func(tx store.Tx) error) error {
	if f.fail {
		return fmt.Errorf("the database is down")
	}
	return f.Store.Atomic(ctx, fn)
}

func TestSyncAnUnavailableStoreAcksNothingAndARetrySucceeds(t *testing.T) {
	l := newSyncLab(t, "", &syncrecv.Config{})
	fs := &failingStore{Store: l.core.Store, fail: true}
	srv, err := server.New(context.Background(), server.Options{Store: fs, Engine: l.core.Engine, Auth: core.DevAuthenticator(),
		Providers: l.core.Config.Providers, Version: "test", Clock: l.clock.now, Log: quiet, SyncReceive: &syncrecv.Config{}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	l.srv = ts
	a := l.send(batch(5, "u"))
	if a.status != 503 || a.header.Get("Retry-After") == "" || a.json(t)["code"] != "store-unavailable" {
		t.Fatalf("%d %s", a.status, a.raw)
	}
	conforms(t, "error", a.raw)
	fs.fail = false
	if a := l.send(batch(5, "u")); a.status != 200 {
		t.Fatalf("%d %s", a.status, a.raw)
	}
	if n := l.tools()["audit.event"]; n != 5 {
		t.Fatalf("%d records", n)
	}
}
