package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	f_log "github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/internal/store/pg"
	"github.com/jfillman/clearance/internal/syncstream"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// SC-11: a stream is read from a database, never from a dump.
func TestPacketStreamUsage(t *testing.T) {
	chain := packetChainFile(t)
	for _, args := range [][]string{
		{"--stream", "site-a", "--file", chain},
		{"--stream", "", "--dsn", "postgres://unused"},
		{"--stream", "site-a"},
	} {
		t.Setenv("CLEARANCE_DSN", "")
		out := filepath.Join(t.TempDir(), "p")
		var so, se bytes.Buffer
		if rc := packetRun(context.Background(), append(args, "--out", out), &so, &se); rc != 2 || !strings.Contains(se.String(), "usage:") {
			t.Errorf("%v: %d %s", args, rc, se.String())
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("%v wrote a directory", args)
		}
	}
}

// SC-11: a dump of a chain that accepted a stream gives the notice on stderr, in packet.json and in the PDF, exit 0.
func TestPacketCommandNamesUnreadStreams(t *testing.T) {
	st := memory.New()
	defer st.Close()
	ctx := context.Background()
	if err := st.Atomic(ctx, func(tx store.Tx) error {
		_, err := tx.Append(ctx, store.Event{"ts": "2026-11-02T10:00:00Z", "tool": "sync.accepted", "boundary": "deployment", "principal": "sender",
			"sync": map[string]any{"stream": "site-a", "count": int64(7), "head_hash": strings.Repeat("a", 64)}}, evidence.Core("test"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	recs, _ := st.Records(ctx, 0, 10)
	line, err := canon.Canonical(recs[0])
	if err != nil {
		t.Fatal(err)
	}
	dump := filepath.Join(t.TempDir(), "chain.jsonl")
	if err := os.WriteFile(dump, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "p")
	var so, se bytes.Buffer
	if rc := packetRun(ctx, []string{"--file", dump, "--from", "2026-11-01", "--to", "2026-11-08", "--out", out}, &so, &se); rc != 0 {
		t.Fatalf("%d %s", rc, se.String())
	}
	if !strings.Contains(se.String(), "NOT IN THIS PACKET") || !strings.Contains(se.String(), "(site-a 7)") {
		t.Fatalf("stderr: %q", se.String())
	}
	for file, want := range map[string]string{"packet.json": `"mirrored_streams_not_read":[{"head_hash":"` + strings.Repeat("a", 64) + `","records":7,"stream":"site-a"}]`,
		"packet.pdf": "NOT IN THIS PACKET"} {
		b, err := os.ReadFile(filepath.Join(out, file))
		if err != nil || !bytes.Contains(b, []byte(want)) {
			t.Errorf("%s does not have %s (%v)", file, want, err)
		}
	}
}

// pgStream is a sender's chain of n records in a receiver's database.
type pgStream struct {
	recs   []store.SyncRecord
	fronts map[int]syncverify.Frontier
	tree   *testonly.Tree
	vkey   string
	signer note.Signer
}

const pgStreamBatch = 1000

func newPGStream(t *testing.T, n, filler int) *pgStream {
	t.Helper()
	return newPGStreamOf(t, n, func(i int) map[string]any {
		return map[string]any{"ts": "2026-11-02T10:00:00Z", "tool": "session.open", "boundary": "runtime",
			"session": fmt.Sprintf("s-%d", i), "result": strings.Repeat("x", filler)}
	})
}

// newPGStreamOf is newPGStream with the records ev gives.
func newPGStreamOf(t *testing.T, n int, ev func(i int) map[string]any) *pgStream {
	t.Helper()
	skey, vkey, err := note.GenerateKey(nil, "lab-log")
	if err != nil {
		t.Fatal(err)
	}
	sg, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	s := &pgStream{fronts: map[int]syncverify.Frontier{}, tree: testonly.New(rfc6962.DefaultHasher), vkey: vkey, signer: sg}
	acc, err := syncverify.NewAccumulator(syncverify.Frontier{})
	if err != nil {
		t.Fatal(err)
	}
	head := evidence.Start
	for i := 0; i < n; i++ {
		rec, _, err := evidence.Seal(head, ev(i), evidence.Core("test"))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := canon.Canonical(rec)
		if err != nil {
			t.Fatal(err)
		}
		h := rec["hash"].(string)
		head = evidence.Checkpoint{Count: head.Count + 1, Head: h}
		s.recs = append(s.recs, store.SyncRecord{Seq: int64(i), Hash: h, Tool: "session.open", Raw: raw})
		if err := acc.Add(h); err != nil {
			t.Fatal(err)
		}
		if (i+1)%pgStreamBatch == 0 || i+1 == n {
			s.fronts[i+1] = acc.Frontier()
		}
		b, _ := hex.DecodeString(h)
		s.tree.AppendData(b)
	}
	return s
}

func (s *pgStream) note(t *testing.T, size int) string {
	t.Helper()
	raw, err := note.Sign(&note.Note{Text: string(f_log.Checkpoint{Origin: "lab-log", Size: uint64(size), Hash: s.tree.HashAt(uint64(size))}.Marshal())}, s.signer)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// load registers id and appends every record, unattested.
func (s *pgStream) load(t *testing.T, st *pg.Store, id string) {
	t.Helper()
	ctx := context.Background()
	if err := st.Atomic(ctx, func(tx store.Tx) error {
		return tx.(store.SyncWriter).RegisterSyncStream(ctx, store.SyncStream{ID: id, Origin: "lab-log", VKeys: []string{s.vkey}, Principals: []string{"a"},
			Binding: store.SyncBindingCheckpoint, AnchorHash: syncverify.Genesis, AnchorFrontier: []string{}})
	}); err != nil {
		t.Fatal(err)
	}
	was, hash := 0, syncverify.Genesis
	for was < len(s.recs) {
		to := min(len(s.recs), was+pgStreamBatch)
		b := store.SyncBatch{Stream: id, WasCount: int64(was), WasHash: hash, Records: s.recs[was:to], HeadCount: int64(to), HeadHash: s.recs[to-1].Hash,
			Frontier: syncstream.Hex(s.fronts[to])}
		if err := st.Atomic(ctx, func(tx store.Tx) error { return tx.(store.SyncWriter).AppendSyncBatch(ctx, b) }); err != nil {
			t.Fatal(err)
		}
		was, hash = to, b.HeadHash
	}
}

// checkpoint stores the sender's checkpoint over every record.
func (s *pgStream) checkpoint(t *testing.T, st *pg.Store, id string) {
	t.Helper()
	ctx, n := context.Background(), len(s.recs)
	if err := st.Atomic(ctx, func(tx store.Tx) error {
		_, err := tx.(store.SyncWriter).AddSyncCheckpoint(ctx, store.SyncCheckpoint{Stream: id, Size: int64(n), Root: fmt.Sprintf("%x", s.tree.HashAt(uint64(n))), Note: s.note(t, n)}, int64(n))
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func openPG(t *testing.T, dsn string) (*pg.Store, *pgx.Conn) {
	t.Helper()
	ctx := context.Background()
	st, err := pg.Open(ctx, dsn, pg.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(ctx) })
	return st, conn
}

// SC-11 Done 3: a stream that does not verify, or that no packet can be made of, exits 1 and writes no directory.
func TestPacketOfAStreamOnADatabaseRefusals(t *testing.T) {
	dsn := scratchDSN(t)
	ctx := context.Background()
	st, conn := openPG(t, dsn)
	s := newPGStream(t, 8, 0)
	for _, id := range []string{"good", "altered", "removed", "root", "diverged", "anchored"} {
		s.load(t, st, id)
		s.checkpoint(t, st, id)
	}
	for _, q := range []string{
		`UPDATE clearance_sync_records SET record = convert_to(replace(convert_from(record, 'UTF8'), 's-5', 's-9'), 'UTF8') WHERE stream = 'altered' AND seq = 5`,
		`DELETE FROM clearance_sync_records WHERE stream = 'removed' AND seq = 5`,
		`UPDATE clearance_sync_checkpoints SET root = repeat('0', 64) WHERE stream = 'root'`,
		`UPDATE clearance_sync_streams SET diverged = true WHERE id = 'diverged'`,
		`UPDATE clearance_sync_streams SET anchor_count = 3, anchor_hash = repeat('1', 64) WHERE id = 'anchored'`,
	} {
		if _, err := conn.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	packetOf := func(id string) (int, string, string, string) {
		out := filepath.Join(t.TempDir(), "p")
		code, so, se := runCLI("packet", "--stream", id, "--dsn", dsn, "--from", "2026-11-01", "--to", "2026-11-08", "--out", out)
		return code, so, se, out
	}
	for id, want := range map[string]string{"altered": "record 5", "removed": "stored at position", "root": "checkpoint 8", "diverged": "diverged",
		"anchored": "starts at an anchor", "nope": "not registered"} {
		code, _, se, out := packetOf(id)
		if code != 1 || !strings.Contains(se, want) {
			t.Errorf("%s: %d %q, want %q", id, code, se, want)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("%s: a directory was written", id)
		}
	}
	code, so, se, out := packetOf("good")
	if code != 0 || !strings.Contains(so, "of the mirrored stream good (sender's log lab-log)") {
		t.Fatalf("good: %d %q %q", code, so, se)
	}
	if code, so, se := runCLI("verify", out, "--no-seen"); code != 2 || !strings.Contains(so, "mirrored stream") {
		t.Fatalf("verify: %d %q %q", code, so, se)
	}
}

// SC-11 Done 7: under a statement_timeout that one read of the whole stream does not fit in, the commands still work.
func TestPacketAndVerifyOfALargeStreamUnderAShortStatementTimeout(t *testing.T) {
	dsn := scratchDSN(t)
	ctx := context.Background()
	st, conn := openPG(t, dsn)
	// Fifty times one page of records, about 95 MB: one statement over all of them is far past a timeout that a page of
	// them is far inside of.
	const n = 50000
	s := newPGStream(t, n, 1500)
	s.load(t, st, "big")
	// A row for every 10 records: partial attestations at 10, 30, ..., each bound to the checkpoint 10 records on, and
	// checkpoints at 20, 40, ..., so both lists take more than one page.
	var sizes, ns []int64
	var roots, cpNotes, attNotes, proofs []string
	for size := 20; size <= n; size += 20 {
		signed := s.note(t, size)
		sizes, roots, cpNotes = append(sizes, int64(size)), append(roots, fmt.Sprintf("%x", s.tree.HashAt(uint64(size)))), append(cpNotes, signed)
		p, err := s.tree.ConsistencyProof(uint64(size-10), uint64(size))
		if err != nil {
			t.Fatal(err)
		}
		hs := make([]string, len(p))
		for i, h := range p {
			hs[i] = `"` + hex.EncodeToString(h) + `"`
		}
		ns, attNotes, proofs = append(ns, int64(size-10)), append(attNotes, signed), append(proofs, "["+strings.Join(hs, ",")+"]")
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO clearance_sync_checkpoints (stream, size, root, note) SELECT 'big', s, r, x FROM unnest($1::bigint[], $2::text[], $3::text[]) AS u(s, r, x)`, []any{sizes, roots, cpNotes}},
		{`INSERT INTO clearance_sync_attestations (stream, n, note, proof) SELECT 'big', s, x, p::jsonb FROM unnest($1::bigint[], $2::text[], $3::text[]) AS u(s, x, p)`, []any{ns, attNotes, proofs}},
		{`UPDATE clearance_sync_streams SET attested_count = $1 WHERE id = 'big'`, []any{n}},
	} {
		if _, err := conn.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := conn.Exec(ctx, "ANALYZE"); err != nil {
		t.Fatal(err)
	}

	whole := func() error {
		rows, err := conn.Query(ctx, `SELECT seq, hash, tool, record, received_at FROM clearance_sync_records WHERE stream = 'big' ORDER BY seq`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var r store.SyncRecord
			if err := rows.Scan(&r.Seq, &r.Hash, &r.Tool, &r.Raw, &r.ReceivedAt); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	if err := whole(); err != nil {
		t.Fatal(err)
	}
	// Both commands finish under a timeout that cancels one statement over all the records. How long a page takes is the
	// machine's: when one is cancelled, the timeout is doubled, twice at most, and it must still cancel the statement over all.
	const most = 300 * time.Millisecond
	t.Cleanup(func() { testStatementTimeout = 0 })
	var out string
	for timeout := 75 * time.Millisecond; ; timeout *= 2 {
		if _, err := conn.Exec(ctx, fmt.Sprintf("SET statement_timeout = %d", timeout.Milliseconds())); err != nil {
			t.Fatal(err)
		}
		var pe *pgconn.PgError
		if err := whole(); !errors.As(err, &pe) || pe.Code != "57014" {
			t.Fatalf("one statement over all records was not cancelled under %v: %v", timeout, err)
		}
		testStatementTimeout = timeout
		code, so, se := runCLI("verify", "--stream", "big", "--dsn", dsn)
		if code == 0 && !strings.Contains(so, fmt.Sprintf("all %d records are attested", n)) {
			t.Fatalf("verify under %v: %q %q", timeout, so, se)
		}
		if code == 0 {
			out = filepath.Join(t.TempDir(), "p")
			if code, so, se = runCLI("packet", "--stream", "big", "--dsn", dsn, "--from", "2026-11-01", "--to", "2026-11-08", "--format", "json", "--out", out); code == 0 {
				t.Logf("both finish under %v", timeout)
				break
			}
		}
		if !strings.Contains(so+se, "57014") {
			t.Fatalf("under %v: %d %q %q", timeout, code, so, se)
		}
		if timeout >= most {
			t.Fatalf("a page did not fit in %v: %d %q %q", timeout, code, so, se)
		}
		t.Logf("a page took more than %v", timeout)
	}
	// The packet it built verifies under the sender's key; with no witness policy that is exit 2, and nothing fails.
	keys := filepath.Join(t.TempDir(), "log-vkeys.txt")
	if err := os.WriteFile(keys, []byte(s.vkey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, so, se := runCLI("verify", out, "--no-seen", "--log-keys", keys)
	if code != 2 || strings.Contains(so, "[FAIL]") {
		t.Fatalf("verify of the packet: %d %q %q", code, so, se)
	}
	for _, want := range []string{"[PASS] records", "[PASS] ledger: checkpoint signed by the sender's log", "[PASS] ledger: inclusion proofs"} {
		if !strings.Contains(so, want) {
			t.Errorf("verify of the packet lacks %q: %q", want, so)
		}
	}
}
