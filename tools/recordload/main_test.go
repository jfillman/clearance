package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
)

func opts(t *testing.T, args ...string) options {
	t.Helper()
	o, err := parseOptions(args, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestPercentile(t *testing.T) {
	var d []time.Duration
	for i := 1; i <= 200; i++ {
		d = append(d, time.Duration(i))
	}
	for p, want := range map[int]time.Duration{50: 100, 99: 198, 100: 200} {
		if got := percentile(d, p); got != want {
			t.Errorf("p%d = %d, want %d", p, got, want)
		}
	}
	if percentile(nil, 99) != 0 || percentile(d[:1], 50) != 1 {
		t.Error("none or one value")
	}
}

func TestOptions(t *testing.T) {
	o := opts(t)
	if o.reduced() != "" || o.pauseFrom != 400*time.Second || o.pauseFor != 400*time.Second {
		t.Fatalf("the defaults are not the full size: %q %+v", o.reduced(), o)
	}
	for _, args := range [][]string{{"--rates", "1,10"}, {"--duration", "2m"}, {"--backlog", "100000"}, {"--checkpoint-interval", "5s"}, {"--witness-pause", "0s,1s"}} {
		if opts(t, args...).reduced() == "" {
			t.Errorf("%v is full-size", args)
		}
		if _, err := parseOptions(append(args, "--require-full"), io.Discard); err == nil {
			t.Errorf("--require-full accepted %v", args)
		}
	}
	for _, args := range [][]string{{"--rates", ""}, {"--rates", "1,1"}, {"--rates", "0"}, {"--duration", "1s"}, {"--duration", "3500ms"}, {"--backlog", "0"},
		{"--witness-pause", "1m"}, {"--witness-pause", "19m,2m"}, {"--target-p99", "0s"}, {"extra"}} {
		if _, err := parseOptions(args, io.Discard); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestDatabaseURL(t *testing.T) {
	got, err := databaseURL("postgres://u:p@h:1/postgres?sslmode=disable", "x")
	if err != nil || got != "postgres://u:p@h:1/x?sslmode=disable" {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"host=h dbname=prod password=secret", "postgres://u:secret@h/a?dbname=b", "postgres://u:secret@h/a?db%6eame=b"} {
		if _, err := databaseURL(bad, "x"); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// The load's records go through the real route and land in the chain, a seeded one carries the same fields as its posted
// twin, and the chain of both verifies.
func TestRecordsAreAccepted(t *testing.T) {
	ps, err := server.ParseProviders(`[{"name":"recordload","version":"0.0.0","principals":["load/writer"],"kinds":["observation","deploy.exception"]}]`)
	if err != nil {
		t.Fatal(err)
	}
	c, err := core.Build(context.Background(), core.Config{Memory: true, Auth: core.DevAuthenticator(), Providers: ps}, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	srv := httptest.NewServer(c.Server.Handler())
	defer srv.Close()
	w := newWriter(srv.URL, "load/writer")
	const n = 20
	start, as := drive(context.Background(), 200, n, func(ctx context.Context, i int) (int64, string) {
		return w.post(ctx, record("t", i, time.Now()))
	})
	m := summarize(200, start, as)
	if m.Written != n || m.P50 <= 0 || m.P99 < m.P50 || m.Achieved <= 0 || m.Achieved > 200 {
		t.Fatalf("%+v", m)
	}
	if p := checkWrites(m, as, wantKinds(n), n); len(p) != 0 {
		t.Fatal(p)
	}
	if _, failed := w.post(context.Background(), record("t", 0, time.Now())); failed != "duplicate" {
		t.Fatalf("a repeated event id: %q", failed)
	}
	if _, failed := newWriter(srv.URL, "someone/else").post(context.Background(), record("t", 99, time.Now())); failed != "403" {
		t.Fatalf("another caller: %q", failed)
	}

	for _, i := range []int{0, 4} {
		now := time.Now()
		r := record("pair", i, now)
		seq, failed := w.post(context.Background(), r)
		if failed != "" {
			t.Fatal(failed)
		}
		ev, err := seedEvent(record("seed", i, now), now)
		if err != nil {
			t.Fatal(err)
		}
		var seeded store.Record
		if err := c.Store.Atomic(context.Background(), func(tx store.Tx) error {
			seeded, err = tx.Append(context.Background(), ev, seedWriter(r.Kind))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		rs, err := c.Store.Records(context.Background(), seq, 1)
		if err != nil || len(rs) != 1 {
			t.Fatal(rs, err)
		}
		if a, b := keys(rs[0]), keys(seeded); !slices.Equal(a, b) {
			t.Errorf("record %d: posted %v, seeded %v", i, a, b)
		}
	}
	all, err := c.Store.Records(context.Background(), 0, 1000)
	if ok, bad := evidence.Verify(all); err != nil || len(all) < n+4 || !ok {
		t.Fatalf("%d records, bad at %d: %v", len(all), bad, err)
	}
}

func keys(r map[string]any) []string {
	var l []string
	for k, v := range r {
		l = append(l, k)
		if k == "verified" || k == "claimed" {
			b, _ := json.Marshal(v)
			l = append(l, string(b))
		}
	}
	slices.Sort(l)
	return l
}

// Every way a rate can write fewer records than it should is a problem.
func TestCheckWrites(t *testing.T) {
	const n = 10
	ok := func() []answer {
		as := make([]answer, n)
		for i := range as {
			as[i] = answer{latency: time.Millisecond, seq: int64(i)}
		}
		return as
	}
	for name, c := range map[string]struct {
		edit    func([]answer)
		counted map[string]int64
		inChain int64
		want    int
	}{
		"all written":               {counted: wantKinds(n), inChain: n},
		"an error":                  {edit: func(a []answer) { a[3].failed = "503" }, counted: wantKinds(n), inChain: n, want: 1},
		"two answers, one record":   {edit: func(a []answer) { a[3].seq = 2 }, counted: wantKinds(n), inChain: n, want: 1},
		"the chain is short":        {counted: wantKinds(n), inChain: n - 1, want: 1},
		"the counter is short":      {counted: map[string]int64{kindObservation: 8, kindException: 1}, inChain: n, want: 1},
		"the counter has no series": {counted: map[string]int64{}, inChain: n, want: 2},
		"nothing was written at all": {edit: func(a []answer) {
			for i := range a {
				a[i].failed = "transport"
			}
		}, counted: map[string]int64{}, want: 4},
	} {
		as := ok()
		if c.edit != nil {
			c.edit(as)
		}
		if got := checkWrites(summarize(1, time.Now(), as), as, c.counted, c.inChain); len(got) != c.want {
			t.Errorf("%s: %d problems, want %d: %v", name, len(got), c.want, got)
		}
	}
}

func TestDriveStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start, as := drive(ctx, 1, 3, func(context.Context, int) (int64, string) { return 1, "" })
	if m := summarize(1, start, as); m.Written == m.Sent {
		t.Fatalf("a stopped run wrote everything: %+v", m)
	}
}

func ledgerText(state string, pending int) string {
	var b strings.Builder
	b.WriteString("# HELP x y\n")
	for _, s := range ledger.States {
		v := 0
		if s == state {
			v = 1
		}
		fmt.Fprintf(&b, "clearance_ledger_state{state=%q} %d\n", s, v)
	}
	fmt.Fprintf(&b, "clearance_ledger_pending_records %d\nclearance_records_written_total{kind=\"observation\",source=\"recordload\"} 7\n", pending)
	return b.String()
}

func TestLedgerState(t *testing.T) {
	m, err := parseMetrics(ledgerText("stalled", 12))
	if err != nil {
		t.Fatal(err)
	}
	if s, p, err := m.ledgerState(); s != "stalled" || p != 12 || err != nil || m.written(kindObservation) != 7 || m.written(kindException) != 0 {
		t.Fatal(s, p, err)
	}
	for name, text := range map[string]string{"no ledger series": "go_goroutines 4\n", "no state is 1": ledgerText("none", 0),
		"two states": strings.Replace(ledgerText("current", 0), `{state="stalled"} 0`, `{state="stalled"} 1`, 1),
		"no pending": strings.Replace(ledgerText("current", 0), "clearance_ledger_pending_records 0\n", "", 1)} {
		m, err := parseMetrics(text)
		if err != nil {
			t.Fatal(err)
		}
		if s, _, err := m.ledgerState(); err == nil {
			t.Errorf("%s: read as %q", name, s)
		}
	}
	if _, err := parseMetrics("nonsense\n"); err == nil {
		t.Error("parsed a line that is not a sample")
	}
}

// fakeCore serves a ledger state and /readyz with a witnessed count.
func fakeCore(t *testing.T, state string, witnessed int64) *watcher {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, ledgerText(state, 0)) })
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"ledger": ledger.Status{Witnessed: witnessed}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &watcher{metricsURL: srv.URL + "/metrics", readyURL: srv.URL + "/readyz", http: srv.Client(), alive: func() error { return nil }}
}

func TestCurrent(t *testing.T) {
	ctx := context.Background()
	if err := fakeCore(t, "current", 5).current(ctx, 5, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := fakeCore(t, "stalled", 5).current(ctx, 5, time.Millisecond); err == nil {
		t.Error("a stalled ledger is current")
	}
	if err := fakeCore(t, "current", 4).current(ctx, 5, time.Millisecond); err == nil {
		t.Error("current about a shorter chain is current")
	}
	w := fakeCore(t, "current", 5)
	w.alive = func() error { return fmt.Errorf("the core ended") }
	if err := w.current(ctx, 5, time.Second); err == nil {
		t.Error("a dead core is current")
	}
	w = fakeCore(t, "none", 5)
	s := w.sample(ctx)
	time.Sleep(50 * time.Millisecond)
	if _, _, err := s.stop(); err == nil {
		t.Error("a sampler that read nothing has no error")
	}
}

func TestCheckOutage(t *testing.T) {
	m := rateResult{Rate: 1, Timeline: []stateAt{{State: "current"}, {State: "checkpointing"}}}
	if checkOutage(m, 400*time.Second, time.Minute) == "" {
		t.Error("an outage the ledger never reported is no problem")
	}
	if checkOutage(m, 40*time.Second, time.Minute) != "" {
		t.Error("a window shorter than the checkpoint interval must show the outage")
	}
	m.Timeline = append(m.Timeline, stateAt{State: ledger.StateWitnessUnavailable})
	if p := checkOutage(m, 400*time.Second, time.Minute); p != "" {
		t.Error(p)
	}
}

func goodReport(o options) *report {
	r := newReport(o)
	for _, rate := range o.rates {
		r.RateResults = append(r.RateResults, rateResult{Rate: rate, Sent: 10, Written: 10, P99: 249.9})
	}
	r.Drain = &drainResult{Backlog: o.backlog, Seconds: 899}
	return r
}

func TestVerdict(t *testing.T) {
	full, small := opts(t), opts(t, "--duration", "2m", "--backlog", "100000")
	for name, c := range map[string]struct {
		o      options
		edit   func(*report)
		result string
		code   int
	}{
		"full, all met":        {full, func(*report) {}, resultPass, 0},
		"p99 at the limit":     {full, func(r *report) { r.rate(50).P99 = 250 }, resultMissed, 1},
		"slow at 100/s":        {full, func(r *report) { r.rate(100).P99 = 9000 }, resultPass, 0},
		"error at 100/s":       {full, func(r *report) { r.rate(100).Errors = map[string]int{"503": 1}; r.rate(100).Written = 9 }, resultMissed, 1},
		"drain at the limit":   {full, func(r *report) { r.Drain.Seconds = 900 }, resultMissed, 1},
		"no drain":             {full, func(r *report) { r.Drain = nil }, resultFailed, 2},
		"a rate did not run":   {full, func(r *report) { r.RateResults = r.RateResults[1:] }, resultFailed, 2},
		"a problem":            {full, func(r *report) { r.problem("x") }, resultFailed, 2},
		"reduced":              {small, func(*report) {}, resultPass, 0},
		"reduced, slow":        {small, func(r *report) { r.rate(50).P99 = 9000; r.Drain.Seconds = 9000 }, resultPass, 0},
		"reduced, a problem":   {small, func(r *report) { r.problem("x") }, resultFailed, 2},
		"reduced, never ended": {small, func(r *report) { r.Drain.Seconds = 0 }, resultFailed, 2},
	} {
		r := goodReport(c.o)
		c.edit(r)
		r.finish(c.o)
		if r.Result != c.result || r.exitCode() != c.code {
			t.Errorf("%s: %s, exit %d", name, r.Result, r.exitCode())
		}
		md := r.markdown()
		if reduced := c.o.duration != fullDuration; reduced == r.Targets.Evaluated || strings.Contains(md, "Targets were not evaluated") != reduced {
			t.Errorf("%s: evaluated %v in\n%s", name, r.Targets.Evaluated, md)
		}
		if dir := t.TempDir(); r.write(dir) != nil {
			t.Errorf("%s: not written", name)
		}
	}
	if newReport(small).exitCode() == 0 {
		t.Error("a report nothing finished is a pass")
	}
}

// The workflow runs weekly and by hand only, reads the repository only, and its defaults are the full size and the approved
// targets, which the docs name too.
func TestWorkflow(t *testing.T) {
	b, err := os.ReadFile("../../.github/workflows/record-load.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		On struct {
			Schedule []map[string]string `yaml:"schedule"`
			Dispatch struct {
				Inputs map[string]struct {
					Default string `yaml:"default"`
				} `yaml:"inputs"`
			} `yaml:"workflow_dispatch"`
			Other map[string]any `yaml:",inline"`
		} `yaml:"on"`
		Permissions map[string]string `yaml:"permissions"`
		Env         map[string]string `yaml:"env"`
	}
	if err := yaml.Unmarshal(b, &wf); err != nil {
		t.Fatal(err)
	}
	if len(wf.On.Schedule) != 1 || len(wf.On.Other) != 0 {
		t.Errorf("triggers: schedule %v, others %v", wf.On.Schedule, wf.On.Other)
	}
	if len(wf.Permissions) != 1 || wf.Permissions["contents"] != "read" {
		t.Errorf("permissions: %v", wf.Permissions)
	}
	in := wf.On.Dispatch.Inputs
	args := []string{"--rates", in["rates"].Default, "--duration", in["duration"].Default, "--backlog", in["backlog"].Default,
		"--target-p99", wf.Env["TARGET_P99"], "--target-drain", wf.Env["TARGET_DRAIN"], "--require-full"}
	o := opts(t, args...)
	if o.targetP99 != defaultTargetP99 || o.targetDrain != defaultTargetDrain || !slices.Equal(o.rates, opts(t).rates) {
		t.Errorf("the workflow passes %v", args)
	}
	for k, v := range map[string]string{"RATES": in["rates"].Default, "DURATION": in["duration"].Default, "BACKLOG": in["backlog"].Default} {
		if want := fmt.Sprintf("%s: ${{ inputs.%s || '%s' }}", k, strings.ToLower(k), v); !strings.Contains(string(b), want) {
			t.Errorf("no %q: a scheduled run has no inputs", want)
		}
	}
	doc, err := os.ReadFile("../../docs/install/chart.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"50 records/s for 20 minutes", "under 250 ms", "1,000,000", "under 15 minutes", "100 records/s for 20 minutes"} {
		if !strings.Contains(string(doc), want) {
			t.Errorf("docs/install/chart.md does not name the target %q", want)
		}
	}
}
