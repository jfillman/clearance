package main

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store/pg"
)

// unclearedMarkers counts the chain-suspect markers no one has cleared.
func unclearedMarkers(t *testing.T, dsn string) (uncleared, all int) {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if err := conn.QueryRow(context.Background(), `SELECT count(*) FILTER (WHERE cleared_at IS NULL), count(*) FROM clearance_chain_suspect`).Scan(&uncleared, &all); err != nil {
		t.Fatal(err)
	}
	return uncleared, all
}

// Done when 2: clear-suspect without a reason exits non-zero and changes nothing; with one it clears every marker, says what
// it cleared, and a second run has nothing to clear.
func TestChainClearSuspect(t *testing.T) {
	dsn := scratchDSN(t)
	s, err := pg.Open(context.Background(), dsn, pg.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	s.EnterChainSuspect(&evidence.BadRecord{Seq: 3, Reason: "a test finding"})
	s.Close()
	if u, a := unclearedMarkers(t, dsn); u != 1 || a != 1 {
		t.Fatalf("markers before: %d of %d", u, a)
	}

	for _, args := range [][]string{
		{"chain", "clear-suspect", "--dsn", dsn},
		{"chain", "clear-suspect", "--dsn", dsn, "--reason", ""},
		{"chain", "clear-suspect", "--dsn", dsn, "--reason", "  "},
		{"chain", "clear-suspect", "--dsn", dsn, "--reason", strings.Repeat("x", pg.MaxClearedReason+1)},
		{"chain", "clear-suspect", "--dsn", dsn, "--reason", "r", "--by", "two\nlines"},
	} {
		code, out, errb := runCLI(args...)
		if code == 0 || out != "" {
			t.Errorf("%q: code %d out %q", args[3:], code, out)
		}
		if len(args) == 4 && !strings.Contains(errb, "--reason is required") {
			t.Errorf("no reason: %q", errb)
		}
	}
	if u, a := unclearedMarkers(t, dsn); u != 1 || a != 1 {
		t.Fatalf("a refused clear changed the markers: %d uncleared of %d", u, a)
	}

	code, out, errb := runCLI("chain", "clear-suspect", "--dsn", dsn, "--reason", "investigated: a test", "--by", "ops-a")
	if code != 0 || !strings.Contains(out, "cleared marker 1: seq 3 found ") || !strings.Contains(out, "a test finding") || !strings.Contains(out, "by ops-a") {
		t.Fatalf("clear: %d %q %q", code, out, errb)
	}
	if u, a := unclearedMarkers(t, dsn); u != 0 || a != 1 {
		t.Fatalf("after the clear: %d uncleared of %d", u, a)
	}
	if code, out, _ := runCLI("chain", "clear-suspect", "--dsn", dsn, "--reason", "again"); code != 0 || out != "no chain-suspect marker to clear\n" {
		t.Fatalf("a second clear: %d %q", code, out)
	}
}

func TestChainClearSuspectUsage(t *testing.T) {
	t.Setenv("CLEARANCE_DSN", "")
	if code, _, _ := runCLI("chain", "clear-suspect", "--reason", "r"); code != 2 {
		t.Fatalf("no dsn: %d", code)
	}
	if code, _, _ := runCLI("chain", "clear-suspect", "--dsn", "x", "--reason", "r", "extra"); code != 2 {
		t.Fatalf("an extra argument: %d", code)
	}
}

// --by defaults to the OS user.
func TestChainClearSuspectDefaultsToTheOSUser(t *testing.T) {
	dsn := scratchDSN(t)
	s, err := pg.Open(context.Background(), dsn, pg.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	s.EnterChainSuspect(&evidence.BadRecord{Seq: 0, Reason: "r"})
	s.Close()
	old := osUser
	osUser = func() string { return "someone" }
	t.Cleanup(func() { osUser = old })
	if code, out, errb := runCLI("chain", "clear-suspect", "--dsn", dsn, "--reason", "r"); code != 0 || !strings.Contains(out, "by someone") {
		t.Fatalf("%d %q %q", code, out, errb)
	}
}
