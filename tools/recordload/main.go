// Command recordload measures what one core takes in and how fast its evidence ledger catches up. It starts a core with
// the ledger on and a clearance-witness against a PostgreSQL, and runs two phases on one chain:
//
//  1. Rates: for each of --rates it writes records to POST /v1/records at that rate for --duration, with the witness process
//     stopped for a window (the middle third by default), then waits until the ledger is current again.
//  2. Backlog drain: with the witness stopped it writes --backlog records, starts the witness, and times how long the
//     ledger takes to be current. The backlog is seeded through the store's own append (real chain records, sealed and
//     hash-chained) while the core is stopped, because the core is the chain's only writer.
//
// Writes are sent when they are due, whether or not earlier ones were answered, and a write's latency counts from when it
// was due: a core that falls behind shows up as latency, not as a lower rate.
//
//	go run ./tools/recordload --out results --duration 2m --backlog 100000
//
// PostgreSQL is --dsn (or RECORDLOAD_DSN): a postgres:// URL of a role that may create databases. The harness makes its own
// database there and drops it. With neither set it starts a throwaway postgres:17 container with docker.
//
// --out gets report.json, report.md and the logs of the core and the witness. The exit status is 0 when every check held
// and no target was missed, 1 when a target was missed, and 2 for anything else: a harness error, a write that failed, a
// record that is not in the chain, a ledger that did not become current. The targets are evaluated only in a full-size run;
// a smaller one says they were not. It is test tooling: run by hand or from .github/workflows/record-load.yaml, never on a
// pull request.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The full size, and the targets approved for it. The workflow passes the same values (TestWorkflow).
const (
	fullDuration = 20 * time.Minute
	fullBacklog  = 1_000_000
	// targetRate is the rate held to --target-p99 without an error, errorFreeRate the rate held to no error only.
	targetRate    = 50
	errorFreeRate = 100

	defaultRates       = "1,10,50,100"
	defaultTargetP99   = 250 * time.Millisecond
	defaultTargetDrain = 15 * time.Minute
	defaultInterval    = time.Minute // the core's own default (ledger.DefaultCheckpointInterval)
)

type options struct {
	dsn, out     string
	rates        []int
	duration     time.Duration
	pause        string
	pauseFrom    time.Duration
	pauseFor     time.Duration
	backlog      int64
	interval     time.Duration
	drainTimeout time.Duration
	targetP99    time.Duration
	targetDrain  time.Duration
	requireFull  bool
}

func parseOptions(args []string, stderr io.Writer) (options, error) {
	var o options
	fs := flag.NewFlagSet("recordload", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rates := fs.String("rates", defaultRates, "writes per second, comma separated, each run for --duration")
	fs.DurationVar(&o.duration, "duration", fullDuration, "how long each rate runs")
	fs.StringVar(&o.pause, "witness-pause", "", "the window of each rate with the witness stopped, as <from>,<for> (default: the middle third)")
	fs.Int64Var(&o.backlog, "backlog", fullBacklog, "records written with the witness stopped, for the drain phase")
	fs.DurationVar(&o.interval, "checkpoint-interval", defaultInterval, "the core's CLEARANCE_LEDGER_CHECKPOINT_INTERVAL")
	fs.DurationVar(&o.drainTimeout, "drain-timeout", 45*time.Minute, "how long the ledger may take to be current before the run fails")
	fs.DurationVar(&o.targetP99, "target-p99", defaultTargetP99, fmt.Sprintf("the p99 write latency target at %d records/s (evaluated in a full-size run only)", targetRate))
	fs.DurationVar(&o.targetDrain, "target-drain", defaultTargetDrain, "the backlog drain target (evaluated in a full-size run only)")
	fs.BoolVar(&o.requireFull, "require-full", false, "refuse to run at reduced sizes (the weekly run: it must evaluate the targets)")
	fs.StringVar(&o.dsn, "dsn", os.Getenv("RECORDLOAD_DSN"), "postgres:// URL of a role that may create databases (default $RECORDLOAD_DSN; unset: a postgres:17 container)")
	fs.StringVar(&o.out, "out", "recordload-results", "directory for the report and the logs")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	for _, r := range strings.Split(*rates, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(r))
		if err != nil || n < 1 || n > 10000 || slices.Contains(o.rates, n) {
			return o, fmt.Errorf("--rates: %q is not a list of distinct rates from 1 to 10000", *rates)
		}
		o.rates = append(o.rates, n)
	}
	if o.duration < 3*time.Second || o.duration%time.Second != 0 {
		return o, errors.New("--duration is a whole number of seconds, at least 3s")
	}
	o.pauseFrom, o.pauseFor = o.duration/3, o.duration/3
	if o.pause != "" {
		from, dur, _ := strings.Cut(o.pause, ",")
		var err1, err2 error
		o.pauseFrom, err1 = time.ParseDuration(from)
		o.pauseFor, err2 = time.ParseDuration(dur)
		if err1 != nil || err2 != nil || o.pauseFrom < 0 || o.pauseFor <= 0 || o.pauseFrom+o.pauseFor > o.duration {
			return o, errors.New("--witness-pause is <from>,<for>, two durations within --duration")
		}
	}
	if o.backlog < 1 || o.drainTimeout <= 0 || o.targetP99 <= 0 || o.targetDrain <= 0 {
		return o, errors.New("--backlog, --drain-timeout and the targets are above zero")
	}
	if o.interval < time.Second || o.interval > time.Hour {
		return o, errors.New("--checkpoint-interval is from 1s to 1h")
	}
	if why := o.reduced(); o.requireFull && why != "" {
		return o, fmt.Errorf("--require-full: this is not a full-size run: %s", why)
	}
	return o, nil
}

// reduced says why a run with these options is not full-size, "" when it is.
func (o options) reduced() string {
	var why []string
	if o.duration < fullDuration {
		why = append(why, fmt.Sprintf("%s per rate, not %s", short(o.duration), short(fullDuration)))
	}
	if o.backlog < fullBacklog {
		why = append(why, fmt.Sprintf("a backlog of %d records, not %d", o.backlog, fullBacklog))
	}
	for _, r := range []int{targetRate, errorFreeRate} {
		if !slices.Contains(o.rates, r) {
			why = append(why, fmt.Sprintf("no run at %d records/s", r))
		}
	}
	if o.pause != "" {
		why = append(why, "the witness pause is not the default")
	}
	if o.interval != defaultInterval {
		why = append(why, "the checkpoint interval is not the default")
	}
	return strings.Join(why, "; ")
}

// short is d without the trailing zero units (20m, not 20m0s).
func short(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func main() {
	o, err := parseOptions(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(0)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "recordload:", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, o))
}

// run is the whole run. The report is written whatever happens, and says failed unless the run got to its end.
func run(ctx context.Context, o options) int {
	if err := os.MkdirAll(o.out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "recordload:", err)
		return 2
	}
	rep := newReport(o)
	if err := measure(ctx, o, rep); err != nil {
		rep.problem("the run stopped: %v", err)
	}
	rep.finish(o)
	if err := rep.write(o.out); err != nil {
		fmt.Fprintln(os.Stderr, "recordload: writing the report:", err)
		return 2
	}
	fmt.Print(rep.markdown())
	for _, p := range rep.Problems {
		fmt.Fprintln(os.Stderr, "recordload: FAILED:", p)
	}
	return rep.exitCode()
}

func logf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, time.Now().UTC().Format("15:04:05")+" "+format+"\n", a...)
}
