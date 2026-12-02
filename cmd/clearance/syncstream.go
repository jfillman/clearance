package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg"
	"github.com/jfillman/clearance/internal/syncstream"
)

// hasStreamFlag says whether args ask for a mirrored stream (--stream <id>, -stream, --stream=<id>).
func hasStreamFlag(args []string) bool {
	for _, a := range args {
		if a == "--stream" || a == "-stream" || strings.HasPrefix(a, "--stream=") || strings.HasPrefix(a, "-stream=") {
			return true
		}
	}
	return false
}

// verifyStreamMain is `clearance verify --stream <id> --dsn <dsn>` (docs/sync.md, Verifying a mirrored stream): a mirrored
// stream read back from the receiver's database, read-only, and checked from the rows alone: the chain from the anchor, every
// stored checkpoint and partial attestation against the registered keys, and the attested count rebuilt from them.
// Exit 0: everything verified and every record attested; 1: a check failed; 2: nothing failed but some records are only
// received (no verified checkpoint of the sender's covers them), which is never reported as verified.
func verifyStreamMain(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	id, rd, closeFn, code := openStream(ctx, "verify", args, stderr)
	if code != 0 {
		return code
	}
	defer closeFn()
	rep, err := syncstream.Verify(ctx, rd, id)
	if errors.Is(err, store.ErrNotFound) {
		fmt.Fprintf(stderr, "verify: the stream %q is not registered in this database\n", id)
		return 1
	}
	if err != nil {
		fmt.Fprintf(stderr, "verify: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "stream %s (origin %s, binding %s): %d records, head %s", rep.Stream, rep.Origin, rep.Binding, rep.Count, rep.Head)
	if rep.AnchorCount > 0 {
		fmt.Fprintf(stdout, ", from anchor %d", rep.AnchorCount)
	}
	fmt.Fprintf(stdout, "\ncheckpoints held: %d, partial attestations held: %d\n", rep.Checkpoints, rep.Attestations)
	if rep.Diverged {
		fmt.Fprintln(stdout, "DIVERGED: a checkpoint of the sender's contradicted the records held; the stream takes no more writes")
	}
	for _, p := range rep.Problems {
		fmt.Fprintf(stdout, "FAIL: %s\n", p)
	}
	switch {
	case !rep.OK():
		return 1
	case rep.Diverged:
		return 1
	case rep.Attested < rep.Count:
		fmt.Fprintf(stdout, "NOT ATTESTED: %d of %d records are covered by a verified checkpoint of the sender's; records %d to %d are received only\n",
			rep.Attested, rep.Count, rep.Attested, rep.Count-1)
		return 2
	}
	fmt.Fprintf(stdout, "ok: the chain verifies and all %d records are attested\n", rep.Attested)
	return 0
}

// chainVerifyStream is `clearance chain verify --stream <id> --dsn <dsn>`: the chain half, in the words and the exit codes
// of `chain verify`, so the copy and its source are compared by one string ("ok <count> head <hash>").
func chainVerifyStream(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	id, rd, closeFn, code := openStream(ctx, "chain verify", args, stderr)
	if code != 0 {
		return code
	}
	defer closeFn()
	rep, err := syncstream.Verify(ctx, rd, id)
	if errors.Is(err, store.ErrNotFound) {
		fmt.Fprintf(stderr, "chain verify: the stream %q is not registered in this database\n", id)
		return 1
	}
	if err != nil {
		fmt.Fprintf(stderr, "chain verify: %v\n", err)
		return 1
	}
	if !rep.ChainOK {
		for _, p := range rep.Problems {
			fmt.Fprintf(stdout, "bad: %s\n", p)
		}
		return 1
	}
	fmt.Fprintf(stdout, "ok %d head %s", rep.Count, rep.Head)
	if rep.AnchorCount > 0 {
		fmt.Fprintf(stdout, " (from anchor %d)", rep.AnchorCount)
	}
	fmt.Fprintln(stdout)
	return 0
}

// openStream parses --stream and --dsn and opens the database read-only.
func openStream(ctx context.Context, name string, args []string, stderr io.Writer) (string, store.SyncReader, func(), int) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	stream := fs.String("stream", "", "the mirrored stream's id")
	dsn := fs.String("dsn", "", "a Postgres DSN, opened read-only (default $CLEARANCE_DSN)")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: clearance %s --stream <id> [--dsn <dsn>]\n", name)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return "", nil, nil, 2
	}
	if *dsn == "" {
		*dsn = os.Getenv("CLEARANCE_DSN")
	}
	if *stream == "" || *dsn == "" || fs.NArg() > 0 {
		fs.Usage()
		return "", nil, nil, 2
	}
	opt, err := dbOptions()
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return "", nil, nil, 1
	}
	r, err := pg.OpenReader(ctx, *dsn, opt)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return "", nil, nil, 1
	}
	return *stream, r, r.Close, 0
}
