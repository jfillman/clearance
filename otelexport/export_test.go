package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	collectorv1 "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	tracev1 "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

// fakeAPI is clearance-api as a record reader sees it: the stream with types=records, and 403 for everything else.
type fakeAPI struct {
	mu      sync.Mutex
	records []map[string]any // in seq order
	afters  []string         // the after= of every stream opened with one
	heads   int              // streams opened with none, which are told the head
	other   []string         // every request for anything else
	forbid  bool             // the account is not a record reader
}

func (f *fakeAPI) add(r ...map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records = append(f.records, r...)
}

func (f *fakeAPI) opened() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.afters)
}

// calls is the streams opened with no cursor, and the requests a record reader may not make.
func (f *fakeAPI) calls() (heads int, other []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.heads, slices.Clone(f.other)
}

func seqOf(r map[string]any) int64 { return int64(r["seq"].(int)) }

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer test-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.mu.Lock()
	records := slices.Clone(f.records)
	f.mu.Unlock()
	q := r.URL.Query()
	f.mu.Lock()
	if r.URL.Path != "/v1/stream" || q.Get("types") != "records" || f.forbid {
		if !f.forbid {
			f.other = append(f.other, r.URL.String())
		}
		f.mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		return
	}
	after := int64(-1)
	if q.Has("after") {
		var err error
		if after, err = strconv.ParseInt(q.Get("after"), 10, 64); err != nil {
			f.mu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.afters = append(f.afters, q.Get("after"))
	} else {
		f.heads++
		if n := len(records); n > 0 {
			after = seqOf(records[n-1])
		}
		fmt.Fprintf(w, "id: %d\n", after)
	}
	f.mu.Unlock()
	fmt.Fprint(w, "retry: 3000\n: clearance stream\n\n")
	for _, rec := range records {
		if seqOf(rec) > after {
			data, _ := json.Marshal(rec)
			fmt.Fprintf(w, "id: %d\nevent: record\ndata: %s\n\n", seqOf(rec), data)
		}
	} // and the stream ends, as the api's does after its lifetime: the exporter reconnects
}

// receiver is an OTLP/HTTP collector that keeps the spans and the raw requests.
type receiver struct {
	mu      sync.Mutex
	down    bool
	reject  bool
	refused int
	// answer, when set, may refuse a request: a status other than 0 is answered with that body.
	answer func(spans []*tracev1.Span) (int, string)
	bodies [][]byte
	spans  []*tracev1.Span
}

func (c *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.down || r.URL.Path != "/v1/traces" {
		c.refused++
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var req collectorv1.ExportTraceServiceRequest
	if err := proto.Unmarshal(body, &req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var spans []*tracev1.Span
	for _, rs := range req.ResourceSpans {
		for _, ss := range rs.ScopeSpans {
			spans = append(spans, ss.Spans...)
		}
	}
	if c.answer != nil {
		if status, text := c.answer(spans); status != 0 {
			c.refused++
			w.WriteHeader(status)
			_, _ = io.WriteString(w, text)
			return
		}
	}
	c.bodies = append(c.bodies, body)
	c.spans = append(c.spans, spans...)
	resp := &collectorv1.ExportTraceServiceResponse{}
	if c.reject {
		resp.PartialSuccess = &collectorv1.ExportTracePartialSuccess{RejectedSpans: 1, ErrorMessage: "no room"}
	}
	out, _ := proto.Marshal(resp)
	w.Header().Set("Content-Type", "application/x-protobuf")
	_, _ = w.Write(out)
}

func (c *receiver) set(down bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.down = down
}

func (c *receiver) got() []*tracev1.Span {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.spans)
}

func (c *receiver) refusals() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refused
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// harness is the fakes and one exporter's environment.
type harness struct {
	t         *testing.T
	api       *fakeAPI
	collector *receiver
	env       map[string]string
	logs      *syncBuffer
}

func newHarness(t *testing.T) *harness {
	h := &harness{t: t, api: &fakeAPI{}, collector: &receiver{}, logs: &syncBuffer{}}
	a, c := httptest.NewServer(h.api), httptest.NewServer(h.collector)
	t.Cleanup(a.Close)
	t.Cleanup(c.Close)
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte("test-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.env = map[string]string{"CLEARANCE_API_URL": a.URL, "CLEARANCE_OTEL_SA_TOKEN_FILE": token,
		"CLEARANCE_OTEL_POSITION_FILE": filepath.Join(dir, "position"), "OTEL_EXPORTER_OTLP_ENDPOINT": c.URL}
	// The OTLP exporter reads these from the process.
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", c.URL)
	return h
}

// start runs the program as main does; the returned stop ends it and checks a clean exit.
func (h *harness) start() (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- run(ctx, nil, func(k string) string { return h.env[k] }, io.Discard, h.logs) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case code := <-done:
				if code != 0 {
					h.t.Errorf("exit %d\n%s", code, h.logs)
				}
			case <-time.After(10 * time.Second):
				h.t.Error("did not stop")
			}
		})
	}
	h.t.Cleanup(stop)
	return stop
}

func (h *harness) position() string {
	b, _ := os.ReadFile(h.env["CLEARANCE_OTEL_POSITION_FILE"])
	return strings.TrimSpace(string(b))
}

func (h *harness) setPosition(s string) {
	if err := os.WriteFile(h.env["CLEARANCE_OTEL_POSITION_FILE"], []byte(s), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) wait(what string, ok func() bool) {
	h.t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			h.t.Fatalf("timed out waiting for %s; position %q, %d spans\n%s", what, h.position(), len(h.collector.got()), h.logs)
		}
	}
}

const (
	claimedTrace = "4bf92f3577b34da6a3ce929d0e0e4736"
	claimedSpan  = "00f067aa0ba902b7"
)

func decision(seq int) map[string]any {
	return map[string]any{"seq": seq, "hash": fmt.Sprintf("%064d", seq), "ts": "2026-12-24T10:00:00Z", "boundary": "runtime",
		"policy": map[string]any{"ref": "core"}, "tool": "repo.pr.open", "agent": "fixer", "decision": "allow", "rule": nil, "tier": 1}
}

func with(r map[string]any, kv ...any) map[string]any {
	for i := 0; i < len(kv); i += 2 {
		r[kv[i].(string)] = kv[i+1]
	}
	return r
}

func attrs(kv []*commonv1.KeyValue) map[string]string {
	out := map[string]string{}
	for _, a := range kv {
		switch v := a.Value.Value.(type) {
		case *commonv1.AnyValue_StringValue:
			out[a.Key] = v.StringValue
		case *commonv1.AnyValue_IntValue:
			out[a.Key] = strconv.FormatInt(v.IntValue, 10)
		default:
			out[a.Key] = fmt.Sprintf("%T", v)
		}
	}
	return out
}

func bySeq(spans []*tracev1.Span) map[string]*tracev1.Span {
	out := map[string]*tracev1.Span{}
	for _, s := range spans {
		out[attrs(s.Attributes)[attrDecisionID]] = s
	}
	return out
}

// Done-when 1: a claimed trace gives a child span, none gives a root span, a record sent twice gives equal ids, and an
// outcome or a deployment record gives no span.
func TestSpansFromRecords(t *testing.T) {
	// A sampler setting must not lose a decision.
	t.Setenv("OTEL_TRACES_SAMPLER", "always_off")
	h := newHarness(t)
	h.api.add(
		with(decision(0), "trace_id", claimedTrace, "span_id", claimedSpan),
		with(decision(1), "decision", "deny", "rule", "T-1"),
		with(decision(2), "outcome_of", map[string]any{"seq": 1}),
		with(decision(3), "boundary", "deployment"),
		map[string]any{"seq": 4, "hash": "h4", "ts": "2026-12-24T10:00:00Z", "boundary": "runtime", "tool": "session.end"},
		with(decision(5), "tool", "model.call", "agent", nil, "tier", nil),
	)
	h.setPosition("-1")
	stop := h.start()
	h.wait("the decisions", func() bool { return h.position() == "5" })
	stop()
	spans := h.collector.got()
	if len(spans) != 3 {
		t.Fatalf("%d spans, want 3 (seq 0, 1 and 5)", len(spans))
	}
	got := bySeq(spans)

	child := got["0"]
	if hex.EncodeToString(child.TraceId) != claimedTrace || hex.EncodeToString(child.ParentSpanId) != claimedSpan {
		t.Errorf("child: trace %x parent %x", child.TraceId, child.ParentSpanId)
	}
	hash := fmt.Sprintf("%064d", 0)
	if !bytes.Equal(child.SpanId, derived("span:", hash)[:8]) {
		t.Errorf("child: span id %x", child.SpanId)
	}
	root := got["1"]
	hash = fmt.Sprintf("%064d", 1)
	if len(root.ParentSpanId) != 0 || !bytes.Equal(root.TraceId, derived("trace:", hash)[:16]) || !bytes.Equal(root.SpanId, derived("span:", hash)[:8]) {
		t.Errorf("root: trace %x span %x parent %x", root.TraceId, root.SpanId, root.ParentSpanId)
	}
	at := uint64(time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC).UnixNano())
	if root.StartTimeUnixNano != at || root.EndTimeUnixNano != at {
		t.Errorf("root: from %d to %d, want both %d", root.StartTimeUnixNano, root.EndTimeUnixNano, at)
	}
	if root.Name != "execute_tool repo.pr.open" || root.Kind != tracev1.Span_SPAN_KIND_INTERNAL ||
		root.GetStatus().GetCode() != tracev1.Status_STATUS_CODE_UNSET {
		t.Errorf("root: name %q kind %v status %v", root.Name, root.Kind, root.GetStatus())
	}
	want := map[string]string{attrDecisionID: "1", attrRecordHash: hash, attrDecision: "deny", attrRule: "T-1", attrTier: "1",
		attrOperationName: "execute_tool", attrToolName: "repo.pr.open", attrAgentName: "fixer"}
	if a := attrs(root.Attributes); fmt.Sprint(a) != fmt.Sprint(want) {
		t.Errorf("attributes %v, want %v", a, want)
	}
	if m := got["5"]; m.Name != "clearance.decision" || len(m.Attributes) != 3 {
		t.Errorf("model call: %q %v", m.Name, attrs(m.Attributes))
	}

	// The same records again (the position put back): equal ids.
	h.setPosition("-1")
	stop = h.start()
	h.wait("the second delivery", func() bool { return len(h.collector.got()) == 6 })
	stop()
	again := bySeq(h.collector.got()[3:])
	for seq, s := range got {
		o := again[seq]
		if !bytes.Equal(s.TraceId, o.TraceId) || !bytes.Equal(s.SpanId, o.SpanId) || !bytes.Equal(s.ParentSpanId, o.ParentSpanId) {
			t.Errorf("seq %s: ids differ on the second delivery", seq)
		}
	}
}

// Done-when 2: a record with every member of the evidence schema filled exports the allowlist and nothing else, to the
// collector and to the log. The members are read from the schema, so one added later is covered without a change here.
func TestOnlyTheAllowlistLeaves(t *testing.T) {
	const mark = "SENSITIVE-"
	b, err := os.ReadFile("../schemas/evidence.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(b, &schema); err != nil || len(schema.Properties) < 40 {
		t.Fatalf("the evidence schema: %v, %d properties", err, len(schema.Properties))
	}
	for _, name := range []string{"reason", "intent", "business_ref", "principal", "args_sha256"} {
		if schema.Properties[name] == nil {
			t.Fatalf("the schema has no %q: this test is not testing it", name)
		}
	}
	full := func(seq int) map[string]any {
		r := map[string]any{}
		for name := range schema.Properties {
			r[name] = mark + name
		}
		r["intent"] = map[string]any{"capture": "full", "sha256": mark + "intent-sha", "text": mark + "intent-text"}
		r["policy"] = map[string]any{"ref": mark + "policy"}
		r["arguments"] = map[string]any{"body": mark + "arguments"}
		delete(r, "outcome_of")
		return with(r, "schema", "clearance.evidence/v1", "seq", seq, "hash", "ab12", "ts", "2026-12-24T10:00:00Z", "boundary", "runtime", "decision", "allow",
			"rule", "T-1", "tier", 2, "tool", "repo.pr.open", "agent", "fixer", "trace_id", claimedTrace, "span_id", claimedSpan)
	}
	h := newHarness(t)
	// Every path that logs: a record that cannot be mapped (a wrong type, no ts), a collector that is down, one that
	// rejects part of a request, and headers that do not parse.
	h.api.add(full(0), with(full(1), "tier", mark+"tier"), with(full(2), "ts", mark+"ts"))
	h.setPosition("-1")
	h.collector.set(true)
	h.collector.reject = true
	stop := h.start()
	h.wait("a refused request", func() bool { return h.collector.refusals() > 0 })
	h.collector.set(false)
	h.wait("the delivery", func() bool { return h.position() == "2" })
	stop()

	spans := h.collector.got()
	if len(spans) != 1 {
		t.Fatalf("%d spans, want 1", len(spans))
	}
	var keys []string
	for k := range attrs(spans[0].Attributes) {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	want := []string{attrDecision, attrDecisionID, attrRecordHash, attrRule, attrTier, attrAgentName, attrOperationName, attrToolName}
	slices.Sort(want)
	if !slices.Equal(keys, want) {
		t.Errorf("attributes %v, want %v", keys, want)
	}
	h.collector.mu.Lock()
	for _, body := range h.collector.bodies {
		if bytes.Contains(body, []byte(mark)) {
			t.Errorf("a request to the collector holds a sensitive value: %q", body)
		}
	}
	h.collector.mu.Unlock()
	logs := h.logs.String()
	if strings.Contains(logs, mark) {
		t.Errorf("a log line holds a sensitive value:\n%s", logs)
	}
	for _, line := range []string{`"seq":1`, `"seq":2`, "rejected part of it", "sending spans to the collector failed"} {
		if !strings.Contains(logs, line) {
			t.Errorf("the log has no %q, so that path was not tested:\n%s", line, logs)
		}
	}
}

// A first start takes the head from the stream's first line and resumes after it, so a record written before the first
// event is sent. With a position it asks for no head. Nothing else is ever requested.
func TestTheHeadLine(t *testing.T) {
	for name, c := range map[string]struct {
		records []map[string]any
		head    string
	}{
		"an empty chain": {nil, "-1"},
		"a chain":        {[]map[string]any{decision(0), decision(1)}, "1"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.api.add(c.records...)
			stop := h.start()
			h.wait("a stream after the head", func() bool { return slices.Contains(h.api.opened(), c.head) })
			if p := h.position(); p != c.head {
				t.Errorf("position %s before any event, want %s", p, c.head)
			}
			next := len(c.records)
			h.api.add(decision(next))
			h.wait("the next record", func() bool { return h.position() == strconv.Itoa(next) })
			stop()
			if got := h.collector.got(); len(got) != 1 || bySeq(got)[strconv.Itoa(next)] == nil {
				t.Errorf("%d spans, want only seq %d", len(got), next)
			}
			heads, other := h.api.calls()
			if heads != 1 || len(other) != 0 {
				t.Errorf("%d streams with no cursor, want 1; other requests %v", heads, other)
			}

			h.api.add(decision(next + 1))
			stop = h.start()
			h.wait("the resumed delivery", func() bool { return h.position() == strconv.Itoa(next+1) })
			stop()
			if heads, other := h.api.calls(); heads != 1 || len(other) != 0 {
				t.Errorf("with a position: %d streams with no cursor in all, want 1; other requests %v", heads, other)
			}
		})
	}
}

// A 403 is logged with the setting to fix, on a first start and with a position; the position does not change.
func TestA403NamesTheSetting(t *testing.T) {
	for name, position := range map[string]string{"a first start": "", "with a position": "0"} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.api.forbid = true
			if position != "" {
				h.setPosition(position)
			}
			stop := h.start()
			h.wait("the refusal", func() bool {
				return strings.Contains(h.logs.String(), "answered 403") &&
					strings.Contains(h.logs.String(), "CLEARANCE_API_RECORD_READERS")
			})
			stop()
			if p := h.position(); p != position {
				t.Errorf("position %q, want %q", p, position)
			}
		})
	}
}

// Done-when 3: with the receiver down the position does not move; after it returns every decision is delivered; a
// restart resumes from the file.
func TestPositionFollowsTheCollector(t *testing.T) {
	h := newHarness(t)
	h.api.add(decision(0), decision(1))
	stop := h.start()
	// A first start begins at the head: the two records above are not sent.
	h.wait("the head", func() bool { return h.position() == "1" })
	h.collector.set(true)
	h.api.add(decision(2), decision(3), decision(4))
	h.wait("two refused requests", func() bool { return h.collector.refusals() >= 2 })
	if p := h.position(); p != "1" {
		t.Fatalf("position %s moved while the collector was down", p)
	}
	h.collector.set(false)
	h.wait("the delivery", func() bool { return h.position() == "4" })
	stop()
	got := bySeq(h.collector.got())
	if len(got) != 3 || got["2"] == nil || got["3"] == nil || got["4"] == nil {
		t.Fatalf("delivered %v, want the decisions 2, 3 and 4", got)
	}

	// Written while the exporter was stopped.
	h.api.add(decision(5))
	streams := len(h.api.opened())
	delivered := len(h.collector.got())
	stop = h.start()
	h.wait("the resumed delivery", func() bool { return h.position() == "5" })
	stop()
	if a := h.api.opened()[streams]; a != "4" {
		t.Errorf("the restart opened the stream after %s, want 4", a)
	}
	if n := h.collector.got()[delivered:]; len(n) != 1 || bySeq(n)["5"] == nil {
		t.Errorf("the restart delivered %d spans, want only seq 5", len(n))
	}
}

// A stop while the collector is down leaves the position, and the next start sends from there.
func TestRestartDuringAnOutage(t *testing.T) {
	h := newHarness(t)
	h.api.add(decision(0))
	h.setPosition("-1")
	h.collector.set(true)
	stop := h.start()
	h.wait("a refused request", func() bool { return h.collector.refusals() > 0 })
	stop()
	if p := h.position(); p != "-1" {
		t.Fatalf("position %s, want -1", p)
	}
	h.collector.set(false)
	h.start()
	h.wait("the delivery", func() bool { return h.position() == "0" && len(h.collector.got()) == 1 })
}

func TestRefusesAConfigurationItCannotUse(t *testing.T) {
	ok := map[string]string{"CLEARANCE_API_URL": "http://api", "CLEARANCE_OTEL_SA_TOKEN_FILE": "/t",
		"CLEARANCE_OTEL_POSITION_FILE": "/p", "OTEL_EXPORTER_OTLP_ENDPOINT": "https://collector:4318"}
	if _, err := configFromEnv(func(k string) string { return ok[k] }); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"no api":            {"CLEARANCE_API_URL", ""},
		"no endpoint":       {"OTEL_EXPORTER_OTLP_ENDPOINT", ""},
		"not a URL":         {"OTEL_EXPORTER_OTLP_ENDPOINT", "collector:4318"},
		"bad headers":       {"OTEL_EXPORTER_OTLP_HEADERS", "SENSITIVE-header"},
		"a missing CA file": {"OTEL_EXPORTER_OTLP_CERTIFICATE", "/nonexistent"},
	} {
		env := map[string]string{}
		for k, v := range ok {
			env[k] = v
		}
		env[change[0]] = change[1]
		var errs bytes.Buffer
		if code := run(context.Background(), nil, func(k string) string { return env[k] }, io.Discard, &errs); code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
		if strings.Contains(errs.String(), "SENSITIVE") {
			t.Errorf("%s: the refusal repeats the value: %s", name, errs.String())
		}
	}
}

func TestAPositionFileThatIsNotASeqIsRefused(t *testing.T) {
	h := newHarness(t)
	h.setPosition("garbage")
	var errs bytes.Buffer
	if code := run(context.Background(), nil, func(k string) string { return h.env[k] }, io.Discard, &errs); code != 1 ||
		!strings.Contains(errs.String(), "position file") {
		t.Errorf("exit %d: %s", code, errs.String())
	}
}

func TestAnOversizedRecordIsReadPastAndReported(t *testing.T) {
	big := strings.Repeat("x", maxEvent+10)
	e := &exporter{log: slog.New(slog.NewJSONHandler(io.Discard, nil)), spans: newSpanner("test")}
	h := newHarness(t)
	h.api.add(with(decision(0), "reason", big), decision(1))
	s := &source{url: h.env["CLEARANCE_API_URL"], tokenFile: h.env["CLEARANCE_OTEL_SA_TOKEN_FILE"], client: http.DefaultClient, idle: time.Minute}
	out := make(chan streamed, 4)
	if err := s.stream(context.Background(), -1, out); err != nil {
		t.Fatal(err)
	}
	var seqs []int64
	for ev := range out {
		seqs = append(seqs, e.add(ev))
	}
	if !slices.Equal(seqs, []int64{0, 1}) || len(e.spans.take()) != 1 {
		t.Errorf("seqs %v: want both events read and one span", seqs)
	}
}
