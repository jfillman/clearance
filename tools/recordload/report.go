package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
)

// The results of a run.
const (
	resultPass   = "pass"
	resultMissed = "targets-missed"
	resultFailed = "failed"
)

// report is report.json; markdown is the same as tables.
type report struct {
	Result   string   `json:"result"` // pass | targets-missed | failed
	Problems []string `json:"problems"`
	Date     string   `json:"date"`
	Commit   string   `json:"commit"`
	Machine  string   `json:"machine"`
	Postgres string   `json:"postgres"`

	Rates             []int   `json:"rates"`
	RateSeconds       float64 `json:"rate_seconds"`
	PauseFromSeconds  float64 `json:"witness_stopped_from_seconds"`
	PauseForSeconds   float64 `json:"witness_stopped_for_seconds"`
	Backlog           int64   `json:"backlog"`
	CheckpointSeconds float64 `json:"checkpoint_interval_seconds"`

	RateResults []rateResult `json:"rate_results"`
	Drain       *drainResult `json:"drain"`
	Growth      []growth     `json:"growth"`
	Targets     targets      `json:"targets"`
}

type rateResult struct {
	Rate     int            `json:"rate"`
	Sent     int            `json:"sent"`
	Written  int            `json:"written"` // answered 200 with a new record
	Errors   map[string]int `json:"errors"`  // by HTTP status, or timeout, transport, bad-answer, duplicate
	Achieved float64        `json:"achieved_per_second"`
	P50      float64        `json:"p50_ms"`
	P99      float64        `json:"p99_ms"`
	Max      float64        `json:"max_ms"`
	// RefusedP99 is the p99 latency of the writes the core refused with an HTTP status (a busy 503, SC-9): how fast it
	// sheds.
	RefusedP99 float64 `json:"refused_p99_ms"`
	// The ledger through the run.
	Timeline        []stateAt `json:"ledger_timeline"`
	MaxPending      int64     `json:"max_pending_records"`
	WitnessFailures float64   `json:"witness_unavailable_failures"`
	SettleSeconds   float64   `json:"settle_seconds"` // from the last answer to current
}

// stateAt is the ledger entering a state, sampled once a second.
type stateAt struct {
	At      float64 `json:"at_seconds"`
	State   string  `json:"state"`
	Pending int64   `json:"pending_records"`
}

type drainResult struct {
	Backlog     int64   `json:"backlog"`
	SeedSeconds float64 `json:"seed_seconds"`
	// CoreStartSeconds is the core's start on the chain with the backlog, the ledger volume filled, to ready.
	CoreStartSeconds float64 `json:"core_start_seconds"`
	PendingBefore    int64   `json:"pending_before"`
	StateBefore      string  `json:"state_before"`
	// Seconds is from the witness's start to clearance_ledger_state{state="current"} 1 with the whole chain witnessed.
	Seconds float64 `json:"seconds"`
	// MarkedSeconds is from the witness's start until every record's row is marked checkpointed, which follows current.
	MarkedSeconds float64   `json:"marked_seconds"`
	Timeline      []stateAt `json:"ledger_timeline"`
}

// growth is how much a table grew over a phase.
type growth struct {
	Phase   string `json:"phase"`
	Table   string `json:"table"`
	Records int64  `json:"records"` // chain records written in the phase
	Heap    int64  `json:"table_bytes"`
	Index   int64  `json:"index_bytes"`
	Total   int64  `json:"total_bytes"` // pg_total_relation_size
}

func (g growth) perMillion(b int64) string {
	if g.Records <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f", float64(b)/float64(g.Records)*1e6/(1<<20))
}

type targets struct {
	Evaluated bool     `json:"evaluated"`
	Why       string   `json:"not_evaluated_because,omitempty"`
	Results   []target `json:"results"`
}

type target struct {
	Target   string `json:"target"`
	Measured string `json:"measured"`
	Met      bool   `json:"met"`
}

func newReport(o options) *report {
	return &report{Result: resultFailed, Problems: []string{}, Date: time.Now().UTC().Format(time.RFC3339), Commit: commit(), Machine: machine(),
		Rates: o.rates, RateSeconds: o.duration.Seconds(), PauseFromSeconds: o.pauseFrom.Seconds(), PauseForSeconds: o.pauseFor.Seconds(),
		Backlog: o.backlog, CheckpointSeconds: o.interval.Seconds(), RateResults: []rateResult{}, Growth: []growth{}, Targets: targets{Results: []target{}}}
}

func (r *report) problem(format string, a ...any) {
	r.Problems = append(r.Problems, fmt.Sprintf(format, a...))
	logf("PROBLEM: "+format, a...)
}

// finish evaluates the targets and sets the result. A phase that has no result is a problem, whatever else was recorded.
func (r *report) finish(o options) {
	for _, rate := range o.rates {
		if r.rate(rate) == nil {
			r.problem("no result for %d records/s", rate)
		}
	}
	if r.Drain == nil || r.Drain.Seconds <= 0 {
		r.problem("no backlog drain result")
	}
	if why := o.reduced(); why != "" {
		r.Targets.Why = "reduced sizes: " + why
	} else {
		r.Targets.Evaluated = true
		r.Targets.Results = []target{r.rateTarget(targetRate, o.targetP99), r.drainTarget(o.targetDrain), r.rateTarget(errorFreeRate, 0)}
	}
	switch {
	case len(r.Problems) > 0:
		r.Result = resultFailed
	case slices.ContainsFunc(r.Targets.Results, func(t target) bool { return !t.Met }):
		r.Result = resultMissed
	default:
		r.Result = resultPass
	}
}

func (r *report) rate(n int) *rateResult {
	for i := range r.RateResults {
		if r.RateResults[i].Rate == n {
			return &r.RateResults[i]
		}
	}
	return nil
}

// rateTarget is every write at rate answered without an error and, with p99 set, the p99 latency under it.
func (r *report) rateTarget(rate int, p99 time.Duration) target {
	t := target{Target: fmt.Sprintf("%d records/s for %s without an error", rate, short(time.Duration(r.RateSeconds)*time.Second)), Measured: "no result"}
	if p99 > 0 {
		t.Target += fmt.Sprintf(", p99 under %s", p99)
	}
	if m := r.rate(rate); m != nil {
		t.Measured = fmt.Sprintf("%d of %d written, p99 %.1f ms", m.Written, m.Sent, m.P99)
		t.Met = m.Sent > 0 && m.Written == m.Sent && len(m.Errors) == 0 && (p99 == 0 || m.P99 < float64(p99)/float64(time.Millisecond))
	}
	return t
}

func (r *report) drainTarget(limit time.Duration) target {
	t := target{Target: fmt.Sprintf("a backlog of %d records current in under %s", r.Backlog, short(limit)), Measured: "no result"}
	if r.Drain != nil && r.Drain.Seconds > 0 {
		t.Measured = fmt.Sprintf("%.1f s", r.Drain.Seconds)
		t.Met = r.Drain.Seconds < limit.Seconds()
	}
	return t
}

func (r *report) exitCode() int {
	switch r.Result {
	case resultPass:
		return 0
	case resultMissed:
		return 1
	}
	return 2
}

func (r *report) write(dir string) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "report.json"), append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "report.md"), []byte(r.markdown()), 0o644)
}

func errorsText(m map[string]int) string {
	if len(m) == 0 {
		return "none"
	}
	var l []string
	for k, n := range m {
		l = append(l, fmt.Sprintf("%s x%d", k, n))
	}
	sort.Strings(l)
	return strings.Join(l, ", ")
}

func timelineText(l []stateAt) string {
	var s []string
	for _, x := range l {
		s = append(s, fmt.Sprintf("%.0fs %s (%d pending)", x.At, x.State, x.Pending))
	}
	return strings.Join(s, ", ")
}

func (r *report) markdown() string {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	p("# Ingest and ledger load run: %s\n", r.Result)
	if !r.Targets.Evaluated {
		p("**Targets were not evaluated**: %s.\n", r.Targets.Why)
	} else {
		p("| target | measured | |\n|---|---|---|")
		for _, t := range r.Targets.Results {
			verdict := "MISSED"
			if t.Met {
				verdict = "met"
			}
			p("| %s | %s | %s |", t.Target, t.Measured, verdict)
		}
		p("")
	}
	for _, x := range r.Problems {
		p("- **FAILED**: %s", strings.ReplaceAll(x, "\n", " "))
	}
	p("\n- date: %s; commit: %s", r.Date, r.Commit)
	p("- machine: %s (the load, the core, the witness and PostgreSQL share it); PostgreSQL %s", r.Machine, r.Postgres)
	p("- each rate runs %.0f s, the witness stopped for %.0f s from %.0f s; checkpoint interval %.0f s", r.RateSeconds, r.PauseForSeconds, r.PauseFromSeconds, r.CheckpointSeconds)
	p("- one machine on one day\n\n## Writes (`POST /v1/records`)\n")
	p("| records/s | sent | written | errors | achieved/s | p50 (ms) | p99 (ms) | max (ms) | refused p99 (ms) | most pending | current after the last answer (s) |\n|---|---|---|---|---|---|---|---|---|---|---|")
	for _, m := range r.RateResults {
		p("| %d | %d | %d | %s | %.2f | %.1f | %.1f | %.1f | %.1f | %d | %.1f |", m.Rate, m.Sent, m.Written, errorsText(m.Errors), m.Achieved, m.P50, m.P99, m.Max, m.RefusedP99, m.MaxPending, m.SettleSeconds)
	}
	p("\nLatency counts from when a write was due. Ledger state, sampled once a second:\n")
	for _, m := range r.RateResults {
		p("- %d/s: %s", m.Rate, timelineText(m.Timeline))
	}
	p("\n## Backlog drain\n")
	if d := r.Drain; d != nil {
		p("| measure | value |\n|---|---|")
		p("| backlog (records) | %d |", d.Backlog)
		p("| ledger before the witness started | %s, %d pending |", d.StateBefore, d.PendingBefore)
		p("| **witness started to ledger current (s)** | %.1f |", d.Seconds)
		p("| witness started to every record marked checkpointed (s) | %.1f |", d.MarkedSeconds)
		p("| seeding the backlog through the store (s) | %.1f |", d.SeedSeconds)
		p("| core start on that chain, to ready (s) | %.1f |", d.CoreStartSeconds)
		p("\nThe time to current includes up to one checkpoint interval (%.0f s): the log asks its witnesses once per interval.", r.CheckpointSeconds)
		p("\nLedger state: %s", timelineText(d.Timeline))
	} else {
		p("No result.")
	}
	p("\n## Growth\n\nMeasured after the records are marked checkpointed and without a manual VACUUM, so it includes dead rows.\n")
	p("| phase | table | chain records | table (MiB) | indexes (MiB) | total (MiB) | total per million records (MiB) |\n|---|---|---|---|---|---|---|")
	for _, g := range r.Growth {
		p("| %s | %s | %d | %.1f | %.1f | %.1f | %s |", g.Phase, g.Table, g.Records, mib(g.Heap), mib(g.Index), mib(g.Total), g.perMillion(g.Total))
	}
	return b.String()
}

func mib(n int64) float64 { return float64(n) / (1 << 20) }

func commit() string {
	if s := os.Getenv("GITHUB_SHA"); s != "" {
		return s
	}
	out, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

// machine is the system, its processors and its memory (the last two from /proc, so on Linux only).
func machine() string {
	s := fmt.Sprintf("%s/%s, %d logical cores", runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "model name") {
				_, v, _ := strings.Cut(l, ":")
				s += ", " + strings.TrimSpace(v)
				break
			}
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var kib int64
		if _, err := fmt.Sscanf(string(b), "MemTotal: %d kB", &kib); err == nil {
			s += fmt.Sprintf(", %.0f GiB", float64(kib)/(1<<20))
		}
	}
	return s
}
