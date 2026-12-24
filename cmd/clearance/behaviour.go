package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/jfillman/clearance/internal/behaviour"
	"github.com/jfillman/clearance/internal/cli"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/internal/store/pg"
)

func init() {
	cli.Register(cli.Command{Name: "behaviour report", Summary: "report what each agent did over a period, from the verified evidence chain: refusals and what followed, escalations, approval latency, and a widen/hold/narrow recommendation (read-only)", Run: behaviourReport})
}

// behaviourReport is `clearance behaviour report`: internal/behaviour over a database opened read-only, or a dump.
func behaviourReport(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("behaviour report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dsn := fs.String("dsn", "", "a Postgres DSN, opened read-only (default $CLEARANCE_DSN when --file is not given)")
	file := fs.String("file", "", "a JSONL dump of the chain instead of a database")
	from := fs.String("from", "", "period start, RFC 3339 or a date (default: --days before --to)")
	to := fs.String("to", "", "period end, exclusive, RFC 3339 or a date (default: now)")
	days := fs.Int("days", 30, "the period's length when --from is not given")
	agent := fs.String("agent", "", "one agent (default: every agent)")
	window := fs.Duration("window", behaviour.DefaultWindow, "how long after a refusal a further call counts as what followed it (1s to 24h)")
	def := behaviour.DefaultThresholds()
	minDecisions := fs.Int("min-decisions", def.MinDecisions, "recommendation: the verified decisions a widen needs (at least 1)")
	maxPressed := fs.Int("max-pressed-refusals", def.MaxPressedRefusals, "recommendation: refusals followed by a retry or another route before it says narrow")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: clearance behaviour report (--dsn <dsn> | --file <chain.jsonl>) [--from .. --to .. | --days N] [--agent a] [--window 5m] [--min-decisions N] [--max-pressed-refusals N]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *file == "" && *dsn == "" {
		*dsn = os.Getenv("CLEARANCE_DSN")
	}
	if (*file == "") == (*dsn == "") || *window <= 0 || fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "behaviour report:", err)
		return 1
	}
	p := behaviour.Params{Agent: *agent, Window: *window, To: time.Now(),
		Thresholds: &behaviour.Thresholds{MinDecisions: *minDecisions, MaxPressedRefusals: *maxPressed}}
	var err error
	if *to != "" {
		if p.To, err = parseWhen(*to); err != nil {
			return fail(err)
		}
	}
	if *from != "" {
		if p.From, err = parseWhen(*from); err != nil {
			return fail(err)
		}
	} else {
		p.From = p.To.Add(-time.Duration(*days) * 24 * time.Hour)
	}
	var src behaviour.Source
	if *file != "" {
		recs, err := readJSONL(*file)
		if err != nil {
			return fail(err)
		}
		if src, err = memory.Load(recs); err != nil {
			return fail(err)
		}
	} else {
		opt, err := dbOptions()
		if err != nil {
			return fail(err)
		}
		r, err := pg.OpenReader(ctx, *dsn, opt)
		if err != nil {
			return fail(err)
		}
		defer r.Close()
		src = r
	}
	rep, err := behaviour.Build(ctx, src, p)
	if err != nil {
		return fail(err)
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return fail(err)
	}
	return 0
}
