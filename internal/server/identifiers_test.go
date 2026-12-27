package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/decide"
	"github.com/jfillman/clearance/internal/definitions"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/provenance"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/internal/vocab/vocabtest"
)

// syncBuffer is a log a test reads while the server may still write to it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// loggedFixture is a core whose whole log the test can read.
func loggedFixture(t *testing.T, cfg core.Config) (*fixture, *syncBuffer) {
	t.Helper()
	return loggedFixtureAt(t, cfg, nil)
}

// loggedFixtureAt is loggedFixture with the core's clock (nil: the real one).
func loggedFixtureAt(t *testing.T, cfg core.Config, clock func() time.Time) (*fixture, *syncBuffer) {
	t.Helper()
	log := &syncBuffer{}
	c, err := core.Build(context.Background(), cfg, clock, slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	srv := httptest.NewServer(sizedHandler(t, c, c.Server.Handler()))
	t.Cleanup(srv.Close)
	return &fixture{t: t, core: c, srv: srv}, log
}

func foreignConfig(t *testing.T) core.Config {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bot.yaml"), []byte(botYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	ps, err := server.ParseProviders(foreignProviders)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config(t, "")
	cfg.Providers, cfg.AgentsDir = ps, dir
	return cfg
}

func setID(member, v string) func(map[string]any) {
	return func(m map[string]any) { m[member].(map[string]any)["id"] = v }
}

// The marker is in every oversized value, so finding it anywhere means the value got there.
const marker = "zq-marker-zq"

func oversized(max int) string { return marker + strings.Repeat("x", max+1-len(marker)) }

func TestANativeIdentifierOverItsCapIsA400AndNothingIsRecorded(t *testing.T) {
	f, log := loggedFixture(t, config(t, ""))
	inContext := func(k string) func(string) func(map[string]any) {
		return func(v string) func(map[string]any) {
			return func(m map[string]any) { m["context"].(map[string]any)[k] = v }
		}
	}
	for field, c := range map[string]struct {
		max  int
		edit func(string) func(map[string]any)
	}{
		"subject.id":  {decide.MaxSubjectID, func(v string) func(map[string]any) { return setID("subject", v) }},
		"resource.id": {decide.MaxResourceID, func(v string) func(map[string]any) { return setID("resource", v) }},
		"context.session.id": {decide.MaxSessionID, func(v string) func(map[string]any) {
			return func(m map[string]any) { m["context"].(map[string]any)["session"].(map[string]any)["id"] = v }
		}},
		"context.session.task_id": {decide.MaxSessionID, func(v string) func(map[string]any) {
			return func(m map[string]any) { m["context"].(map[string]any)["session"].(map[string]any)["task_id"] = v }
		}},
		"context.hold.by": {decide.MaxSubjectID, func(v string) func(map[string]any) {
			return func(m map[string]any) {
				m["context"].(map[string]any)["hold"] = map[string]any{"by": v, "until": "2026-11-01T00:00:00Z", "reason": "r"}
			}
		}},
		"context.hold.reason": {decide.MaxHoldReason, func(v string) func(map[string]any) {
			return func(m map[string]any) {
				m["context"].(map[string]any)["hold"] = map[string]any{"by": "user:b", "until": "2026-11-01T00:00:00Z", "reason": v}
			}
		}},
		"context.session_id": {decide.MaxSessionID, inContext("session_id")},
	} {
		for _, v := range []string{oversized(c.max), oversized(2 << 20)} {
			a := f.do("POST", "/access/v1/evaluation", gw, request(t, prOpenAllowed, c.edit(v))).
				want(t, 400, fmt.Sprintf("%s is %d bytes long, and at most %d are accepted", field, len(v), c.max))
			if strings.Contains(fmt.Sprint(a.body), marker) {
				t.Errorf("%s: the answer quotes the value", field)
			}
		}
	}
	if n := len(f.records()); n != 0 {
		t.Errorf("%d records", n)
	}
	if strings.Contains(log.String(), marker) {
		t.Error("the log quotes the value")
	}
}

func TestAForeignIdentifierOverItsCapIsARecordedDenyWithoutTheValue(t *testing.T) {
	f, log := loggedFixture(t, foreignConfig(t))
	other := foreignCall(botSpiffeID, "chat.recv", nil)
	other["action"] = map[string]any{"name": "resources/read"} // refused as unsupported, whose record named the resource
	for _, c := range []struct {
		name, field string
		max         int
		body        map[string]any
		principal   any // the record's
	}{
		{"a tool name", "resource.id", decide.MaxResourceID, foreignCall(botSpiffeID, "", nil), botSpiffeID},
		{"a resource of an unsupported action", "resource.id", decide.MaxResourceID, other, botSpiffeID},
		{"a subject", "subject.id", decide.MaxSubjectID, foreignCall("", "chat.recv", nil), nil},
	} {
		for _, prefix := range []string{"", "agent:"} { // not permitted, and permitted, to the provider as a subject
			for _, v := range []string{prefix + oversized(c.max), prefix + oversized(2<<20)} {
				setID(strings.TrimSuffix(c.field, ".id"), v)(c.body)
				before := len(f.records())
				a := f.do("POST", "/access/v1/evaluation", edgePrincipal, c.body).want(t, 200, "")
				said := fmt.Sprintf("%s is %d bytes long, and at most %d are accepted", c.field, len(v), c.max)
				if a.body["decision"] != false || foreignCtx(a)["reason"] != "unparsable-request" || foreignCtx(a)["message"] != said || a.body["decision_id"] == nil {
					t.Fatalf("%s: %.400v", c.name, a.body)
				}
				if len(f.records()) != before+1 {
					t.Fatalf("%s: %d records, want %d", c.name, len(f.records()), before+1)
				}
				r := lastForeign(t, f)
				if r["decision"] != "deny" || r["reason"] != "unparsable-request" || r["result"] != said || r["tool"] != "foreign.unparsable" || r["principal"] != c.principal {
					t.Fatalf("%s: %.400v", c.name, r)
				}
				raw, err := canon.Canonical(r)
				if err != nil {
					t.Fatal(err)
				}
				if len(raw) > 8<<10 {
					t.Errorf("%s: the record is %d bytes", c.name, len(raw))
				}
				if bytes.Contains(raw, []byte(marker)) || strings.Contains(fmt.Sprint(a.body), marker) {
					t.Errorf("%s: the value is in the record or the answer", c.name)
				}
			}
		}
	}
	if ok, bad := evidence.Verify(f.records()); !ok {
		t.Errorf("the chain breaks at %d", bad)
	}
	if strings.Contains(log.String(), marker) {
		t.Error("the log quotes the value")
	}
}

// A refused open quotes the limits it asked for. The answer and the stored record hold a bounded part of them.
func TestALongRefusalIsStoredAndAnsweredShort(t *testing.T) {
	f := newFixture(t, config(t, ""))
	const limits = `{"tier_ceiling":"T2","ttl_minutes":30,"tool_calls":10,"github_calls":10,"open_prs":1,"model_tokens":10,
	 "children":1,"tools":["catalog.read"],"models":["m"],"network":"clearance","compute":"small"}`
	big := `"` + strings.Repeat("x", 2<<20) + `"`
	for i, asked := range []string{`{"network":` + big + `}`, `{"compute":` + big + `}`, `{` + big + `:1}`, `{"tier_ceiling":` + big + `}`,
		`{"tools":[` + big + `]}`, `{"models":[` + big + `]}`} {
		a := f.do("POST", "/access/v1/evaluation", gw, `{"subject":{"type":"principal","id":"user:a","properties":{"kind":"user","tier_ceiling":2}},
		 "action":{"name":"session.open","properties":{"limits":`+asked+`}},"resource":{"type":"agent","id":"coder"},
		 "context":{"now":"2026-09-26T12:00:00Z","new_session_id":"s-1","agent":{"name":"coder","kind":"task","identity_type":"delegated",
		  "limits":`+limits+`}}}`).want(t, 200, "")
		recs := f.records()
		if a.body["decision"] != false || len(recs) != i+1 {
			t.Fatalf("%.40s: decision %v, %d records", asked, a.body["decision"], len(recs))
		}
		said, _ := a.body["context"].(map[string]any)["message"].(string)
		if len(said) > decide.MaxMessage || recs[i]["result"] != said {
			t.Errorf("%.40s: the message is %d bytes, or the record's result is another", asked, len(said))
		}
		raw, err := canon.Canonical(map[string]any(recs[i]))
		if err != nil {
			t.Fatal(err)
		}
		if answered, _ := json.Marshal(a.body); len(raw) > 12<<10 || len(answered) > 12<<10 {
			t.Errorf("%.40s: a record of %d bytes, an answer of %d", asked, len(raw), len(answered))
		}
	}
	if ok, bad := evidence.Verify(f.records()); !ok {
		t.Errorf("the chain breaks at %d", bad)
	}
}

// A clearance.yaml that is refused is quoted by the gate's message, which the change, the answer and deploy.deny carry.
func TestALongClearanceYamlKeyIsCutInTheAnswerAndTheRecord(t *testing.T) {
	big := strings.Repeat("の", (1<<20)/3)
	for name, policy := range map[string]map[string]any{"key": {big: 1}, "outage key": {"outage": map[string]any{big: "hold"}}} {
		f := memFixture(t)
		body := change("pending")
		body["policy"] = policy
		a := f.do("POST", "/v1/clearances", ci, body).want(t, 200, "")
		said, _ := a.body["deny_reason"].(string)
		if a.body["state"] != "denied" || len(said) > evidence.MaxResult || !strings.HasSuffix(said, "8192 bytes]") || !utf8.ValidString(said) {
			t.Fatalf("%s: state %v, a reason of %d bytes", name, a.body["state"], len(said))
		}
		recs := slices.DeleteFunc(f.records(), func(r store.Record) bool { return r["tool"] == gate.KindConfig }) // the caller's mode, not this change
		if n := len(recs); n != 2 || recs[n-1]["tool"] != "deploy.deny" || recs[n-1]["result"] != said {
			t.Fatalf("%s: %d records, or the last one's result is not the answer's reason", name, n)
		}
		for _, r := range recs {
			raw, err := canon.Canonical(map[string]any(r))
			if err != nil {
				t.Fatal(err)
			}
			if len(raw) > 16<<10 {
				t.Errorf("%s: a %v record of %d bytes", name, r["tool"], len(raw))
			}
		}
	}
}

// A record-only registration's result names the rule that decided, which can quote an object's kind.
func TestALongRuleIsCutInARecordOnlyResult(t *testing.T) {
	f := memFixture(t)
	body := change("pending")
	body["enforcement"] = "record-only"
	body["paths"] = []string{} // else a path's rule, which is short, names the tier
	body["objects"].([]any)[0].(map[string]any)["kind"] = strings.Repeat("x", 1<<20)
	body["objects"].([]any)[0].(map[string]any)["fields"] = []string{"/spec/replicas"}
	f.do("POST", "/v1/clearances", ci, body).want(t, 200, "")
	n := 0
	for _, r := range f.records() {
		if r["tool"] != "deploy.recorded" {
			continue
		}
		n++
		if said, _ := r["result"].(string); !strings.HasPrefix(said, "record-only: would ") || len(said) > evidence.MaxResult || !strings.HasSuffix(said, "8192 bytes]") {
			t.Errorf("a result of %d bytes: %.100q", len(said), said)
		}
		would, _ := r["would_have"].(map[string]any)
		for _, k := range []string{"text", "rule"} {
			if said, _ := would[k].(string); len(said) > evidence.MaxResult || !strings.HasSuffix(said, "8192 bytes]") {
				t.Errorf("would_have.%s of %d bytes: %.100q", k, len(said), said)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d deploy.recorded records", n)
	}
}

// would_have.reasons is bounded as a whole list, however short each entry is.
func TestAManyReasonsAreCutInARecordOnlyWouldHave(t *testing.T) {
	f := memFixture(t)
	body := change("pending")
	body["enforcement"] = "record-only"
	body["paths"] = []string{}
	var objects []any
	for i := range 40 {
		objects = append(objects, map[string]any{"apiVersion": "v1", "kind": "Widget", "namespace": "demo",
			"name": fmt.Sprintf("w%02d-%s", i, strings.Repeat("x", 1000)), "fields": []string{"/spec/replicas"}})
	}
	body["objects"] = objects
	f.do("POST", "/v1/clearances", ci, body).want(t, 200, "")
	n := 0
	for _, r := range f.records() {
		if r["tool"] != "deploy.recorded" {
			continue
		}
		n++
		would, _ := r["would_have"].(map[string]any)
		reasons, _ := would["reasons"].([]any)
		total := 0
		for _, x := range reasons {
			s, ok := x.(string)
			if !ok {
				t.Fatalf("a reason is %T", x)
			}
			total += len(s)
		}
		if len(reasons) < 2 {
			t.Fatalf("%d reasons", len(reasons))
		}
		if last, _ := reasons[len(reasons)-1].(string); total > evidence.MaxResult || len(reasons) >= 40 || !strings.HasSuffix(last, "8192 bytes]") {
			t.Errorf("%d reasons of %d bytes, the last %.100q", len(reasons), total, last)
		}
	}
	if n != 1 {
		t.Errorf("%d deploy.recorded records", n)
	}
}

// refusingIndex is a store whose Append fails as store/pg's does for an id too long to index, and whose transaction
// then cannot commit, as Postgres's cannot.
type refusingIndex struct{ store.Store }

type refusingIndexTx struct {
	store.Tx
	refused *bool
}

func (s refusingIndex) Atomic(ctx context.Context, fn func(tx store.Tx) error) error {
	refused := false
	err := s.Store.Atomic(ctx, func(tx store.Tx) error { return fn(refusingIndexTx{tx, &refused}) })
	if err == nil && refused {
		return errors.New("commit of an aborted transaction")
	}
	return err
}

func (x refusingIndexTx) Append(context.Context, store.Event, evidence.Writer) (store.Record, error) {
	*x.refused = true
	return nil, &store.IDTooLongError{Field: "session"}
}

// POST /v1/records answers it with a 400; an evaluation, whose ids are capped before they get there, is never an allow.
func TestAnIDTooLongToIndexIsA400AndNothingIsRecorded(t *testing.T) {
	f := memFixture(t)
	f.core.Server.SwapStore(refusingIndex{f.core.Store})
	f.do("POST", "/v1/records", gw, sessionOpened("s-1", "t-1")).want(t, 400, "session is too long to index")
	// A deploy.outcome is appended by the gate, inside its own operation.
	f.core.Gate.Store = refusingIndex{f.core.Gate.Store}
	f.do("POST", "/v1/records", "hangar-prod/argocd/argocd-agent", map[string]any{"provider": "argo-gate", "kind": "deploy.outcome",
		"record": map[string]any{"app": "a", "target": "t", "outcome": map[string]any{}}}).want(t, 400, "session is too long to index")
	if a := f.do("POST", "/access/v1/evaluation", gw, request(t, prOpenAllowed, nil)).want(t, 503, "could not be recorded"); a.body["decision"] != nil {
		t.Errorf("native: %v", a.body)
	}
	foreign := newFixture(t, foreignConfig(t))
	foreign.core.Server.SwapStore(refusingIndex{foreign.core.Store})
	a := foreign.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "chat.recv", nil)).want(t, 200, "")
	if a.body["decision"] != false {
		t.Errorf("foreign: %v", a.body)
	}
	if n := len(f.records()) + len(foreign.records()); n != 0 {
		t.Errorf("%d records", n)
	}
}

// lateEdit changes an event between the decision and the store's Append: a route that lets an identifier past its decoder.
type lateEdit struct {
	store.Store
	field, v string
}

type lateEditTx struct {
	store.Tx
	s *lateEdit
}

func (s *lateEdit) Atomic(ctx context.Context, fn func(tx store.Tx) error) error {
	return s.Store.Atomic(ctx, func(tx store.Tx) error { return fn(&lateEditTx{tx, s}) })
}

func (x *lateEditTx) Append(ctx context.Context, ev store.Event, w evidence.Writer) (store.Record, error) {
	ev[x.s.field] = x.s.v
	return x.Tx.Append(ctx, ev, w)
}

// The backstop: a decision whose record Seal refuses is not answered as an allow, on either profile.
func TestADecisionWhoseRecordIsRefusedForAnIdentifierIsNeverAnAllow(t *testing.T) {
	for _, field := range []string{"tool", "principal", "result"} {
		v := oversized(evidence.MaxResult) // over every cap
		native, nlog := loggedFixture(t, config(t, ""))
		if a := native.evaluate(prOpenAllowed, nil); a.body["decision"] != true {
			t.Fatal("the call is not an allow to begin with", a.body)
		}
		native.core.Server.SwapStore(&lateEdit{Store: native.core.Store, field: field, v: v})
		a := native.do("POST", "/access/v1/evaluation", gw, request(t, prOpenAllowed, nil)).want(t, 503, "could not be recorded")
		if a.body["decision"] != nil {
			t.Errorf("native %s: %v", field, a.body)
		}

		foreign, flog := loggedFixture(t, foreignConfig(t))
		call := foreignCall(botSpiffeID, "chat.recv", nil)
		if a := foreign.do("POST", "/access/v1/evaluation", edgePrincipal, call); a.body["decision"] != true {
			t.Fatal("the call is not an allow to begin with", a.body)
		}
		foreign.core.Server.SwapStore(&lateEdit{Store: foreign.core.Store, field: field, v: v})
		a = foreign.do("POST", "/access/v1/evaluation", edgePrincipal, call).want(t, 200, "")
		if a.body["decision"] != false || foreignCtx(a)["reason"] != decide.ReasonNotRecorded || a.body["decision_id"] != nil {
			t.Errorf("foreign %s: %v", field, a.body)
		}

		for name, f := range map[string]*fixture{"native": native, "foreign": foreign} {
			if n := len(f.records()); n != 1 {
				t.Errorf("%s %s: %d records, want the first call's", name, field, n)
			}
		}
		if strings.Contains(nlog.String()+flog.String(), marker) {
			t.Errorf("%s: the log quotes the value", field)
		}
	}
}

// rewritten is a sealed record as an earlier core would have sealed it with new in place of old, rehashed.
func rewritten(t *testing.T, r map[string]any, old, new string) map[string]any {
	t.Helper()
	bare := map[string]any{}
	for k, v := range r {
		if k != "hash" {
			bare[k] = v
		}
	}
	body, err := canon.Canonical(bare)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(body, []byte(old)) {
		t.Fatalf("the record does not hold %q", old)
	}
	body = bytes.ReplaceAll(body, []byte(old), []byte(new))
	v, err := canon.Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	out := v.(map[string]any)
	out["hash"] = canon.SHA256Hex(body)
	return out
}

// A decision from before the caps is loaded and verified, and its outcome and its provenance, which copy its identifiers,
// are still recorded.
func TestAnOldDecisionOverTheCapsKeepsItsOutcomeAndProvenance(t *testing.T) {
	f := memFixture(t)
	f.evaluate(prOpenAllowed, func(m map[string]any) {
		s := m["context"].(map[string]any)["session"].(map[string]any)
		s["id"], s["task_id"], m["context"].(map[string]any)["session_id"] = "s-old-session", "t-old-task", "s-old-session"
	})
	long := strings.Repeat("s", 2<<20)
	old := rewritten(t, rewritten(t, f.records()[0], "s-old-session", long), "t-old-task", "t-"+long)
	st, err := memory.Load([]store.Record{old})
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(context.Background(), server.Options{Store: st, Engine: f.core.Engine, Auth: core.DevAuthenticator(),
		Providers: f.core.Config.Providers, Log: quiet, MaxClockSkew: -1})
	if err != nil {
		t.Fatal(err)
	}
	h := httptest.NewServer(s.Handler())
	defer h.Close()
	g := &fixture{t: t, core: &core.Core{Store: st}, srv: h}
	g.do("POST", "/v1/decisions/0/outcome", gw, effectBody()).want(t, 200, "")
	recs := g.records()
	if len(recs) != 2 || recs[1]["session"] != long || recs[1]["task_id"] != "t-"+long {
		t.Fatalf("%d records, or the outcome does not name the decision's session", len(recs))
	}
	g.evaluate(prOpenAllowed, nil) // a new decision chains onto them
	if ok, bad := evidence.Verify(g.records()); !ok {
		t.Fatalf("the chain breaks at %d", bad)
	}
}

func TestProvenanceStillFindsAReceiptOverTheCaps(t *testing.T) {
	f := memFixture(t)
	f.evaluate(prOpenAllowed, func(m map[string]any) {
		m["context"].(map[string]any)["session"].(map[string]any)["task_id"] = "t-old-task"
	})
	f.do("POST", "/v1/decisions/0/outcome", gw, effectBody()).want(t, 200, "")
	long := "t-" + strings.Repeat("s", 3<<10)
	dec := rewritten(t, f.records()[0], "t-old-task", long)
	out := rewritten(t, f.records()[1], "t-old-task", long)
	out = rewritten(t, out, f.records()[0]["hash"].(string), dec["hash"].(string)) // prev_hash and outcome_of.hash
	st, err := memory.Load([]store.Record{dec, out})
	if err != nil {
		t.Fatal(err)
	}
	prov := &provenance.Service{Store: st, Clock: time.Now, Defs: definitions.NewRegistry(nil),
		Config: provenance.Config{Verifiers: []string{ci}, AgentLogins: []string{vocabtest.AgentLogin}}}
	body := map[string]any{"repo": "jfillman/gate-api", "pr": json.Number("32"), "head": headSHA, "paths": []any{"app.js"}, "author": vocabtest.AgentLogin}
	if _, err := prov.Provenance(context.Background(), authn.Principal{ID: ci}, body); err != nil {
		t.Fatal(err)
	}
	recs, err := st.Records(context.Background(), 0, 10)
	if err != nil || len(recs) != 3 || recs[2]["task_id"] != long {
		t.Fatalf("%v: %d records, or the verdict does not name the receipt's task", err, len(recs))
	}
}

// A mirrored stream takes records over the caps: it copies another chain, and does not seal.
func TestSyncMirrorsAnOldDecisionOverTheCaps(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		src := newSender(t, "lab-log").grow(2, "lab")
		head := evidence.Checkpoint{Count: 2, Head: src.recs[1]["hash"].(string)}
		rec, _, err := evidence.Seal(head, map[string]any{"ts": "2026-11-01T11:00:00Z", "tool": "old.tool", "boundary": "runtime",
			"principal": "old-principal", "session": "old-session", "decision": "deny",
			"policy": map[string]any{"ref": "core"}}, senderWriter)
		if err != nil {
			t.Fatal(err)
		}
		old := rec
		for from, n := range map[string]int{"old.tool": 40 << 10, "old-principal": 40 << 10, "old-session": 3 << 10} {
			old = rewritten(t, old, from, strings.Repeat("o", n))
		}
		src.recs = append(src.recs, old)
		src.grow(2, "lab")
		l.register("lab", src, store.SyncBindingCheckpoint, nil).is(t, 201, "")
		l.push("lab", src.batch("lab", 0, 5, 5)).is(t, 200, "")
		if st := l.stream("lab"); st.HeadCount != 5 || st.AttestedCount != 5 {
			t.Fatalf("%+v", st)
		}
		l.verifyOK("lab")
		got, err := l.rd().SyncRecords(context.Background(), "lab", 2, 1)
		if err != nil || len(got) != 1 {
			t.Fatalf("%d records, %v", len(got), err)
		}
		if want, _ := canon.Canonical(old); !bytes.Equal(got[0].Raw, want) {
			t.Fatal("the mirrored record differs")
		}
	})
}

// On Postgres a session or a task id is an index key. The ids are random, so that compression cannot make one fit.
func TestALongSessionIsA400OnPostgresNotAFailedWrite(t *testing.T) {
	f := newFixture(t, config(t, pgDSN(t)))
	random := func(n int) string {
		b := make([]byte, n/2)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(b)
	}
	for _, field := range []string{"id", "task_id"} {
		set := func(v string) func(map[string]any) {
			return func(m map[string]any) {
				c := m["context"].(map[string]any)
				c["session"].(map[string]any)[field] = v
				if field == "id" {
					c["session_id"] = v
				}
			}
		}
		f.do("POST", "/access/v1/evaluation", gw, request(t, prOpenAllowed, set(random(16<<10)))).want(t, 400, "at most 256 are accepted")
		f.evaluate(prOpenAllowed, set(random(decide.MaxSessionID))) // the longest accepted id is stored
	}
	if ok, bad := evidence.Verify(f.records()); !ok || len(f.records()) != 2 {
		t.Fatalf("%d records, the chain breaks at %d", len(f.records()), bad)
	}
}

// An outcome copies its decision's identifiers, whatever their length, but effect.repo is the provider's own new value.
func TestAnEffectRepoOverItsCapIsA400AndNothingIsRecorded(t *testing.T) {
	f, log := loggedFixture(t, config(t, ""))
	id := decisionID(t, f.evaluate(prOpenAllowed, nil))
	body := effectBody()
	for _, n := range []int{513, 32 << 10} {
		body["effect"].(map[string]any)["repo"] = marker + "/" + strings.Repeat("x", n-len(marker)-1)
		a := f.do("POST", "/v1/decisions/"+id+"/outcome", gw, body).
			want(t, 400, fmt.Sprintf("effect.repo is %d bytes long, and at most 512 are accepted", n))
		if strings.Contains(fmt.Sprint(a.body), marker) {
			t.Error("the answer quotes the value")
		}
	}
	if n := len(f.records()); n != 1 {
		t.Errorf("%d records, want the decision's", n)
	}
	if strings.Contains(log.String(), marker) {
		t.Error("the log quotes the value")
	}
	body["effect"].(map[string]any)["repo"] = "jfillman/" + strings.Repeat("x", 512-len("jfillman/"))
	f.do("POST", "/v1/decisions/"+id+"/outcome", gw, body).want(t, 200, "")
}

func TestAnOwnerOverItsCapIsA400AndNothingIsRecorded(t *testing.T) {
	f, log := loggedFixture(t, config(t, ""))
	body := change("pending")
	for _, n := range []int{201, 2 << 20} {
		prefix := "group:default/" + marker
		body["owner"] = prefix + strings.Repeat("x", n-len(prefix))
		a := f.do("POST", "/v1/clearances", ci, body).want(t, 400, fmt.Sprintf("owner is %d bytes long, and at most 200 are accepted", n))
		if strings.Contains(fmt.Sprint(a.body), marker) {
			t.Error("the answer quotes the value")
		}
	}
	if n := len(f.records()); n != 0 {
		t.Errorf("%d records", n)
	}
	if strings.Contains(log.String(), marker) {
		t.Error("the log quotes the value")
	}
	body["owner"] = "group:default/" + strings.Repeat("x", 200-len("group:default/"))
	f.do("POST", "/v1/clearances", ci, body).want(t, 200, "")
}

// repo is in the target of the record each route writes.
func TestARepoOverItsCapIsA400AndNothingIsRecorded(t *testing.T) {
	f, log := loggedFixture(t, config(t, ""))
	repo := func(owner string, n int) string { return owner + "/" + strings.Repeat("x", n-len(owner)-1) }
	for path, body := range map[string]map[string]any{
		"/v1/clearances": change("pending"),
		"/v1/provenance": {"repo": "", "pr": 32, "head": headSHA, "paths": []string{"app.js"}, "author": "dana"},
	} {
		body["repo"] = repo("jfillman", 512)
		f.do("POST", path, ci, body).want(t, 200, "")
		before := len(f.records())
		if before == 0 {
			t.Fatalf("%s: the call at the cap was not recorded", path)
		}
		for _, n := range []int{513, 2 << 20} {
			body["repo"] = repo(marker, n)
			a := f.do("POST", path, ci, body).want(t, 400, fmt.Sprintf("repo is %d bytes long, and at most 512 are accepted", n))
			if strings.Contains(fmt.Sprint(a.body), marker) {
				t.Errorf("%s: the answer quotes the value", path)
			}
		}
		if n := len(f.records()); n != before {
			t.Errorf("%s: %d records, want %d", path, n, before)
		}
	}
	if strings.Contains(log.String(), marker) {
		t.Error("the log quotes the value")
	}
}
