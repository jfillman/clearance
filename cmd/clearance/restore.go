package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	f_log "github.com/transparency-dev/formats/log"

	"github.com/jfillman/clearance/internal/cli"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg"
)

// `clearance restore verify` (N-11, beta): the checks a restored database must pass before a core starts on it. The chain
// verifies from genesis; the last witnessed checkpoint the database holds still matches the chain; every witness of the
// policy still holds exactly that checkpoint; and so the next record continues from the head the witnesses cosigned. A
// restore that does not continue from it (the witnesses cosigned records the restored chain lacks, or another tree) is a
// finding: it is recorded as a chain-suspect marker, so the core starts in chain-suspect until an operator clears it. It
// fails closed: a witness that cannot be reached, or an answer it cannot check, is a failure, never a pass.
//
// With --checkpoint it holds the chain to a newer checkpoint of the same log than the database has, and asks the witnesses
// about that one (restore_checkpoint.go).
func init() {
	cli.Register(cli.Command{Name: "restore verify", Summary: "beta: check a restored database against the chain and the witnesses (--dsn, --witness-policy or --no-witness); a fork is recorded as a chain-suspect marker", Run: restoreVerify})
}

// restoreFinding is a restored chain that does not continue from the witnessed head: it is recorded as a marker.
type restoreFinding struct {
	seq    int64
	reason string
}

func restoreVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("restore verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dsn := fs.String("dsn", "", "a Postgres DSN of the restored database (default $CLEARANCE_DSN); a finding is written to it as a chain-suspect marker")
	policyFile := fs.String("witness-policy", "", "the ledger's witness policy file (default $CLEARANCE_LEDGER_WITNESS_POLICY_FILE): every witness in it is asked")
	noWitness := fs.Bool("no-witness", false, "the deployment runs without the ledger: check the chain only (refused when the database holds a witnessed checkpoint)")
	timeout := fs.Duration("timeout", ledger.DefaultWitnessTimeout, "how long one witness may take to answer")
	cpFile := fs.String("checkpoint", "", "a newer checkpoint of the same log than the database holds (a signed note with its cosignatures, such as ledger/checkpoint.txt of an evidence packet): the chain is held to it and the witnesses are asked about it")
	logKeysFile := fs.String("log-keys", "", "with --checkpoint, the log's public keys (signed-note vkeys, one per line, the key in use first, retired keys after). Needed when the database holds no key of the log, which is always so with key source file")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: clearance restore verify --dsn <dsn> (--witness-policy <file> | --no-witness) [--checkpoint <file> [--log-keys <file>]] [--timeout <duration>]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	switch {
	case given["checkpoint"] && *cpFile == "", given["log-keys"] && *logKeysFile == "":
		// An unset shell variable must not turn into a check without the file.
		fmt.Fprintln(stderr, "restore verify: --checkpoint and --log-keys need a file name")
		return 2
	case given["log-keys"] && !given["checkpoint"]:
		fmt.Fprintln(stderr, "restore verify: --log-keys goes with --checkpoint")
		return 2
	case given["checkpoint"] && *noWitness:
		fmt.Fprintln(stderr, "restore verify: --checkpoint and --no-witness exclude each other: the witnesses are asked about the checkpoint")
		return 2
	}
	if *dsn == "" {
		*dsn = os.Getenv("CLEARANCE_DSN")
	}
	if *policyFile != "" && *noWitness {
		fmt.Fprintln(stderr, "restore verify: --witness-policy and --no-witness exclude each other")
		return 2
	}
	if *policyFile == "" && !*noWitness {
		*policyFile = os.Getenv("CLEARANCE_LEDGER_WITNESS_POLICY_FILE")
	}
	if *dsn == "" || fs.NArg() > 0 || (*policyFile == "" && !*noWitness) || *timeout <= 0 {
		fs.Usage()
		return 2
	}
	var witnesses []ledger.PolicyWitness
	var policy []byte
	if !*noWitness {
		var err error
		if policy, err = os.ReadFile(*policyFile); err == nil {
			witnesses, err = ledger.PolicyWitnesses(policy)
		}
		if err != nil {
			fmt.Fprintf(stderr, "restore verify: the witness policy: %v\n", err)
			return 1
		}
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stdout, "FAIL: "+format+"\n", a...)
		return 1
	}

	opt, err := dbOptions()
	if err != nil {
		fmt.Fprintf(stderr, "restore verify: %v\n", err)
		return 1
	}
	r, err := pg.OpenReader(ctx, *dsn, opt)
	if err != nil {
		fmt.Fprintf(stderr, "restore verify: %v\n", err)
		return 1
	}
	defer r.Close()

	// 0. The checkpoint file, before anything is read of the chain: a file that cannot be used ends the check here, with
	// nothing recorded.
	var newer *newerCheckpoint
	each := func(int64, string) {}
	if *cpFile != "" {
		var refused checkpointRefusal
		newer, err = loadNewerCheckpoint(ctx, r, *cpFile, *logKeysFile, policy)
		switch {
		case errors.As(err, &refused):
			fmt.Fprintf(stdout, "REFUSED: %s; the restore was not checked and nothing was recorded\n", refused)
			return 2
		case err != nil:
			fmt.Fprintf(stderr, "restore verify: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "checkpoint file: %d records root %s (origin %s): signed by the log and cosigned as the witness policy asks\n", newer.size, hex.EncodeToString(newer.root), newer.origin)
		each = newer.add
	}

	// 1. The chain, from genesis.
	cp, err := r.Verify(ctx, each)
	var bad *evidence.BadRecord
	switch {
	case errors.As(err, &bad):
		fmt.Fprintf(stdout, "chain: bad seq %d: %s\n", bad.Seq, bad.Reason)
		return fail("the restored chain does not verify")
	case err != nil:
		fmt.Fprintf(stderr, "restore verify: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "chain: ok %d head %s\n", cp.Count, cp.Head)
	if err := noteUnclearedMarkers(ctx, r, stdout); err != nil {
		return fail("the chain-suspect markers could not be read (%v): a core started on this database may start in chain-suspect", err)
	}

	// 2. The last witnessed checkpoint the database holds.
	held, err := r.LedgerCheckpoint(ctx)
	haveHeld := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		fmt.Fprintf(stderr, "restore verify: %v\n", err)
		return 1
	}
	if *noWitness {
		if haveHeld {
			fmt.Fprintf(stdout, "witnessed checkpoint: %d records (origin %s, stored %s)\n", held.Size, held.Origin, held.At.Format(time.RFC3339))
			return fail("the database holds a witnessed checkpoint, so the ledger was on: pass --witness-policy; --no-witness is only for a deployment without the ledger")
		}
		fmt.Fprintln(stdout, "witness: not checked (--no-witness; the database holds no witnessed checkpoint)")
		fmt.Fprintln(stdout, "PASS: the restored chain verifies (chain only, not checked against a witness)")
		return 0
	}
	if !haveHeld && newer == nil {
		return fail("the database holds no witnessed checkpoint, so the restore cannot be checked against the witnesses (a deployment that never ran the ledger uses --no-witness); %s", checkpointHint)
	}
	if haveHeld {
		fmt.Fprintf(stdout, "witnessed checkpoint: %d records root %s (origin %s, stored %s)\n", held.Size, held.Root, held.Origin, held.At.Format(time.RFC3339))
		if msg := checkHeldNote(held); msg != "" {
			return fail("the stored witnessed checkpoint is inconsistent: %s", msg)
		}
	} else {
		fmt.Fprintln(stdout, "witnessed checkpoint: the database holds none")
	}

	var findings []restoreFinding
	var failures []string
	// 3. The chain against its own witnessed checkpoint: long enough, and the same tree.
	switch {
	case !haveHeld:
	case held.Size > cp.Count:
		findings = append(findings, restoreFinding{seq: cp.Count, reason: fmt.Sprintf(
			"restore verify: the restored chain holds %d records and its last witnessed checkpoint covers %d: records %d to %d are missing", cp.Count, held.Size, cp.Count, held.Size-1)})
	default:
		roots, err := ledger.Roots(ctx, r, held.Size)
		if err != nil {
			fmt.Fprintf(stderr, "restore verify: %v\n", err)
			return 1
		}
		if got := hex.EncodeToString(roots[0]); got != held.Root {
			findings = append(findings, restoreFinding{seq: held.Size - 1, reason: fmt.Sprintf(
				"restore verify: the restored chain's first %d records hash to %s, the checkpoint a witness signed says %s", held.Size, got, held.Root)})
		} else {
			fmt.Fprintf(stdout, "chain root at %d: matches the witnessed checkpoint\n", held.Size)
		}
	}
	// ... and against the newer one of the file.
	ask := askedCheckpoint{size: uint64(held.Size), seq: held.Size - 1, note: held.Note, name: "the database's checkpoint", fork: "the restored database's checkpoint",
		behind: "holds an older checkpoint than the database: its state was lost or restored from an older copy; restore the witness's state"}
	if newer != nil {
		f, err := newer.against(cp.Count)
		if err != nil {
			fmt.Fprintf(stderr, "restore verify: %v\n", err)
			return 1
		}
		if f != nil {
			findings = append(findings, *f)
		} else {
			fmt.Fprintf(stdout, "chain root at %d: matches the checkpoint file\n", newer.size)
		}
		ask = newer.asked(cp.Count)
	}

	// 4. Every witness, asked whether that checkpoint is still the latest it cosigned.
	client := &http.Client{Timeout: *timeout}
	for _, w := range witnesses {
		res, err := ledger.ProbeWitness(ctx, client, w, ask.note)
		if err != nil {
			fmt.Fprintf(stdout, "witness %s (%s): unreachable: %v\n", w.Name, w.URL, err)
			failures = append(failures, fmt.Sprintf("witness %s could not be asked", w.Name))
			continue
		}
		switch res.Verdict {
		case ledger.ProbeSame:
			fmt.Fprintf(stdout, "witness %s (%s): holds the same checkpoint (%d records); its cosignature verifies\n", w.Name, w.URL, res.Size)
		case ledger.ProbeAhead:
			fmt.Fprintf(stdout, "witness %s (%s): cosigned %d records, %s %d\n", w.Name, w.URL, res.Size, ask.name, ask.size)
			if cp.Count < 0 || res.Size > uint64(cp.Count) { // compared unsigned: a witness size past int64 is past any chain
				findings = append(findings, restoreFinding{seq: cp.Count, reason: fmt.Sprintf(
					"restore verify: witness %s cosigned more records than the restored chain holds (%d): records from %d on are missing, so the next record would fork from what the witness saw",
					w.Name, cp.Count, cp.Count)})
			} else {
				failures = append(failures, fmt.Sprintf("witness %s cosigned %d records, more than %s (%d); the chain holds %d, but the root the witness signed at %d cannot be checked from here (it needs the log's checkpoint of that size); %s",
					w.Name, res.Size, ask.name, ask.size, cp.Count, res.Size, checkpointHint))
			}
		case ledger.ProbeBehind:
			fmt.Fprintf(stdout, "witness %s (%s): holds %d records, less than %s (%d)\n", w.Name, w.URL, res.Size, ask.name, ask.size)
			failures = append(failures, fmt.Sprintf("witness %s %s", w.Name, ask.behind))
		case ledger.ProbeFork:
			fmt.Fprintf(stdout, "witness %s (%s): cosigned a different tree of %d records: %s\n", w.Name, w.URL, ask.size, res.Detail)
			findings = append(findings, restoreFinding{seq: ask.seq, reason: fmt.Sprintf(
				"restore verify: witness %s cosigned a different tree of %d records than %s", w.Name, ask.size, ask.fork)})
		default:
			fmt.Fprintf(stdout, "witness %s (%s): refused: %s\n", w.Name, w.URL, res.Detail)
			failures = append(failures, fmt.Sprintf("witness %s refused the check", w.Name))
		}
	}

	// 5. A finding is recorded, never only printed.
	recordFailed := false
	for _, f := range findings {
		m, created, err := pg.RecordChainSuspect(ctx, *dsn, opt, f.seq, f.reason)
		switch {
		case err != nil:
			fmt.Fprintf(stdout, "finding (NOT recorded: %v): seq %d: %s\n", err, f.seq, f.reason)
			recordFailed = true
		case created:
			fmt.Fprintf(stdout, "finding recorded as chain-suspect marker %d: seq %d: %s\n", m.ID, f.seq, f.reason)
		default:
			fmt.Fprintf(stdout, "finding already recorded as chain-suspect marker %d: seq %d: %s\n", m.ID, f.seq, f.reason)
		}
	}
	switch {
	case len(findings) > 0:
		if recordFailed {
			return fail("the restored chain does not continue from the witnessed head, and a finding could not be recorded: do not start a core on this database")
		}
		return fail("the restored chain does not continue from the witnessed head; a core started on this database is in chain-suspect until `clearance chain clear-suspect` after an investigation (with the ledger on it does not start at all while the database's own witnessed checkpoint or the ledger volume holds more records than the chain)")
	case len(failures) > 0:
		for _, f := range failures {
			fmt.Fprintf(stdout, "  %s\n", f)
		}
		return fail("the restore could not be confirmed against every witness")
	}
	if n := cp.Count - int64(ask.size); n > 0 { // no finding: the size is at most the chain's
		fmt.Fprintf(stdout, "%d record(s) after the witnessed head are not yet witnessed; the core sends them in its next checkpoint\n", n)
	}
	fmt.Fprintf(stdout, "PASS: the restored chain verifies and continues from the head every witness cosigned (%d records)\n", ask.size)
	return 0
}

// checkHeldNote compares the stored checkpoint's note with its row: the size, root and origin the row says are the ones the
// note (which is what the witnesses are sent) carries. "" when they agree.
func checkHeldNote(held store.LedgerCheckpoint) string {
	text, _, ok := bytes.Cut(held.Note, []byte("\n\n"))
	if !ok {
		return "its note is not a signed note"
	}
	var c f_log.Checkpoint
	if _, err := c.Unmarshal(append(bytes.Clone(text), '\n')); err != nil {
		return "its note: " + err.Error()
	}
	switch {
	case held.Size < 0 || c.Size != uint64(held.Size):
		return fmt.Sprintf("the note is of %d records, the row says %d", c.Size, held.Size)
	case hex.EncodeToString(c.Hash) != held.Root:
		return fmt.Sprintf("the note's root is %s, the row says %s", base64.StdEncoding.EncodeToString(c.Hash), held.Root)
	case held.Origin != "" && c.Origin != held.Origin:
		return fmt.Sprintf("the note is of log %q, the row says %q", c.Origin, held.Origin)
	}
	return ""
}

// noteUnclearedMarkers says how many chain-suspect markers the restored database already holds uncleared: a core started on it
// starts in chain-suspect whatever this check finds. Only a table that does not exist (no core of a release with markers
// has run on the database) is no marker; any other error is returned.
func noteUnclearedMarkers(ctx context.Context, r *pg.Reader, stdout io.Writer) error {
	var exists bool
	if err := queryOne(ctx, r, &exists, `SELECT to_regclass('clearance_chain_suspect') IS NOT NULL`); err != nil {
		return err
	}
	if !exists {
		return nil
	}
	var n int64
	if err := queryOne(ctx, r, &n, `SELECT count(*) FROM clearance_chain_suspect WHERE cleared_at IS NULL`); err != nil {
		return err
	}
	if n > 0 {
		fmt.Fprintf(stdout, "note: the database holds %d uncleared chain-suspect marker(s): a core starts on it in chain-suspect\n", n)
	}
	return nil
}

// queryOne scans the one value of a one-row query into dst.
func queryOne(ctx context.Context, r *pg.Reader, dst any, sql string) error {
	rows, done, err := r.Query(ctx, sql)
	if err != nil {
		return err
	}
	defer done()
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return errors.New("no row")
	}
	if err := rows.Scan(dst); err != nil {
		return err
	}
	rows.Close()
	return rows.Err()
}
