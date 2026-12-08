package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"time"

	"github.com/jfillman/clearance/internal/cli"
	"github.com/jfillman/clearance/internal/store/pg"
)

func init() {
	cli.Register(cli.Command{Name: "chain clear-suspect", Summary: "clear the chain-suspect markers after an investigation (--dsn, --reason; the next core start records the clear in the chain)", Run: chainClearSuspect})
}

// osUser is the default of --by: the OS user running the command.
var osUser = func() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return os.Getenv("USER")
}

// chainClearSuspect clears every chain-suspect marker not yet cleared (CF-7). It does not need the core stopped: a running
// core keeps its in-memory state until it restarts, and that start appends one audit.event per cleared marker.
func chainClearSuspect(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("chain clear-suspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dsn := fs.String("dsn", "", "a Postgres DSN of the core's database (default $CLEARANCE_DSN)")
	reason := fs.String("reason", "", "why the finding is cleared: what was investigated and what was done (required)")
	by := fs.String("by", "", "who clears it (default: the OS user)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, `usage: clearance chain clear-suspect --dsn <dsn> --reason "<text>" [--by <name>]`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dsn == "" {
		*dsn = os.Getenv("CLEARANCE_DSN")
	}
	if *dsn == "" || fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	if *by == "" {
		*by = osUser()
	}
	if err := pg.CheckClear(*by, *reason); err != nil {
		if errors.Is(err, pg.ErrNoReason) {
			fmt.Fprintln(stderr, "chain clear-suspect: --reason is required: say what was investigated and what was done")
		} else {
			fmt.Fprintf(stderr, "chain clear-suspect: %v\n", err)
		}
		return 2
	}
	opt, err := dbOptions()
	if err != nil {
		fmt.Fprintf(stderr, "chain clear-suspect: %v\n", err)
		return 1
	}
	cleared, err := pg.ClearChainSuspect(ctx, *dsn, opt, *by, *reason)
	if err != nil {
		fmt.Fprintf(stderr, "chain clear-suspect: %v\n", err)
		return 1
	}
	if len(cleared) == 0 {
		fmt.Fprintln(stdout, "no chain-suspect marker to clear")
		return 0
	}
	for _, m := range cleared {
		fmt.Fprintf(stdout, "cleared marker %d: seq %d found %s: %s\n", m.ID, m.Seq, m.FoundAt.UTC().Format(time.RFC3339), m.Reason)
	}
	fmt.Fprintf(stdout, "cleared %d marker(s) by %s at %s; restart the core: it records the clear in the chain and re-runs the check\n",
		len(cleared), *by, cleared[0].ClearedAt.UTC().Format(time.RFC3339))
	return 0
}
