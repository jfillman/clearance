package core

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg"
	"github.com/jfillman/clearance/internal/store/storetest"
)

// replaceLastRecord swaps record n-1 of dsn's n-record chain (seedChain's) for another record chained to the true record
// n-2: the chain stays valid and ends at another head. The other chain's first n-1 records are seedChain's, so record n-1 of
// dsn must be the only one that differs: dsn holds seedChain's records and one more.
func replaceLastRecord(t *testing.T, dsn string, n int) {
	t.Helper()
	ctx := context.Background()
	other := earlyDSN(t)
	seedChain(t, other, n-1)
	s, err := pg.Open(ctx, other, pg.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Atomic(ctx, func(tx store.Tx) error {
		_, err := tx.Append(ctx, store.Event{"tool": "t", "i": 1000}, storetest.Writer)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	src, err := pgx.Connect(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close(ctx)
	var hash, prev, rec string
	if err := src.QueryRow(ctx, `SELECT hash, prev_hash, record::text FROM clearance_evidence WHERE seq = $1`, n-1).Scan(&hash, &prev, &rec); err != nil {
		t.Fatal(err)
	}
	dst, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close(ctx)
	if _, err := dst.Exec(ctx, `UPDATE clearance_evidence SET hash = $2, prev_hash = $3, record = $4::jsonb WHERE seq = $1`, n-1, hash, prev, rec); err != nil {
		t.Fatal(err)
	}
}

// Done when 1, at the core: a replaced tail found by a pass, then a restart. The restarted core verifies the chain clean from
// genesis, and still starts in chain-suspect from the marker: every write is 503, /readyz is 503 with the same body, the gauge
// is 1, reads answer and the verifier runs no pass. The start's other steps (the signing key, the directory file's record,
// the start checkpoint) run and are refused without stopping it. The same holds without a key.
func TestACoreStartsInChainSuspectFromAnUnclearedMarker(t *testing.T) {
	const seeded = 6
	dsn := earlyDSN(t)
	seedChain(t, dsn, seeded)
	sg := newSigner(t)
	c := verifyCore(t, dsn, sg, io.Discard) // writes the start checkpoint at 6
	ctx := context.Background()
	if code := c.post(t); code != 200 { // record 6, above the checkpoint
		t.Fatalf("a write: %d", code)
	}
	const n = seeded + 1
	replaceLastRecord(t, dsn, n)
	c.verifyOnce(ctx)
	code, before := c.readyz(t)
	if code != 503 || !strings.Contains(before, `"seq":6`) {
		t.Fatalf("readyz after the pass: %d %s", code, before)
	}
	c.Close()
	cpsBefore := checkpoints(t, dsn)

	dir := filepath.Join(t.TempDir(), "directory.yaml")
	writeDir(t, dir, dirDoc)
	var logs lockedBuffer
	cfg := Config{DSN: dsn, Listen: "127.0.0.1:0", Auth: DevAuthenticator(), Version: "test", ExpireEvery: time.Hour, MaxClockSkew: -1,
		Providers: []server.Provider{{Name: "gw", Version: "1", Principals: []string{"site/gw"}}}, Signer: sg, DirectoryFile: dir}
	c2, err := Build(ctx, cfg, nil, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatalf("the core did not start in chain-suspect: %v", err)
	}
	t.Cleanup(c2.Close)
	code, after := c2.readyz(t)
	var sp server.Suspect
	if code != 503 || after != before || json.Unmarshal([]byte(after), &sp) != nil || sp.State != "chain-suspect" || sp.Seq != n-1 {
		t.Fatalf("readyz after the restart: %d %s (before: %s)", code, after, before)
	}
	if code := c2.post(t); code != 503 {
		t.Fatalf("a write after the restart: %d", code)
	}
	if metric(t, c2.progress, "clearance_chain_suspect") != "1" {
		t.Fatal("the gauge is not 1 after the restart")
	}
	if h, _, err := c2.Store.Head(ctx); err != nil || h != n-1 {
		t.Fatalf("a read after the restart: %d %v", h, err)
	}
	if cps := checkpoints(t, dsn); len(cps) != len(cpsBefore) {
		t.Fatalf("a checkpoint was written over the suspect chain: %v -> %v", cpsBefore, cps)
	}
	for _, want := range []string{"chain-suspect marker is not cleared", "signing with the key already published", "directory file's record is not written"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("no log %q:\n%s", want, logs.String())
		}
	}
	done := make(chan struct{})
	go func() { c2.runVerifier(ctx); close(done) }() // ctx never ends: the loop must return on its own
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the verifier ran in a core that started in chain-suspect")
	}
	c2.Close()

	c3 := verifyCore(t, dsn, nil, io.Discard) // no key
	if code, body := c3.readyz(t); code != 503 || body != before {
		t.Fatalf("readyz without a key: %d %s", code, body)
	}
	if code := c3.post(t); code != 503 {
		t.Fatalf("a write without a key: %d", code)
	}
}
