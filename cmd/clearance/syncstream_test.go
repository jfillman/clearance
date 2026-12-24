package main

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	f_log "github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg"
	"github.com/jfillman/clearance/internal/syncstream"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// scratchDSN is a database of its own on CLEARANCE_TEST_DSN's server.
func scratchDSN(t *testing.T) string {
	t.Helper()
	admin := os.Getenv("CLEARANCE_TEST_DSN")
	if admin == "" {
		t.Skip("CLEARANCE_TEST_DSN not set")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("clr_cli_%d", os.Getpid())
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		conn.Close(ctx)
	})
	u, _ := url.Parse(admin)
	u.Path = "/" + name
	return u.String()
}

// `clearance chain verify --stream` on the copy says what `chain verify --file` says of the source, byte for byte;
// `clearance verify --stream` checks the stored checkpoints too, and never calls records that only arrived verified.
func TestVerifyAMirroredStreamOnADatabase(t *testing.T) {
	dsn := scratchDSN(t)
	raw, err := os.ReadFile(extended)
	if err != nil {
		t.Fatal(err)
	}
	var recs []store.SyncRecord
	acc, _ := syncverify.NewAccumulator(syncverify.Frontier{})
	tree := testonly.New(rfc6962.DefaultHasher)
	var head string
	for i, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		v, err := canon.Parse([]byte(l))
		if err != nil {
			t.Fatal(err)
		}
		m := v.(map[string]any)
		c, _ := canon.Canonical(m)
		h := m["hash"].(string)
		recs = append(recs, store.SyncRecord{Seq: int64(i), Hash: h, Tool: fmt.Sprint(m["tool"]), Raw: c})
		_ = acc.Add(h)
		b := make([]byte, 32)
		fmt.Sscanf(h, "%x", &b)
		tree.AppendData(b)
		head = h
	}
	skey, vkey, err := note.GenerateKey(nil, "lab-log")
	if err != nil {
		t.Fatal(err)
	}
	sg, _ := note.NewSigner(skey)
	cp, err := note.Sign(&note.Note{Text: string(f_log.Checkpoint{Origin: "lab-log", Size: uint64(len(recs)), Hash: tree.Hash()}.Marshal())}, sg)
	if err != nil {
		t.Fatal(err)
	}
	st, err := pg.Open(context.Background(), dsn, pg.Options{})
	if err != nil {
		t.Fatal(err)
	}
	err = st.Atomic(context.Background(), func(tx store.Tx) error {
		sw := tx.(store.SyncWriter)
		for _, id := range []string{"copy", "bare"} {
			if err := sw.RegisterSyncStream(context.Background(), store.SyncStream{ID: id, Origin: "lab-log", VKeys: []string{vkey}, Principals: []string{"a"},
				Binding: store.SyncBindingCheckpoint, AnchorHash: syncverify.Genesis, AnchorFrontier: []string{}}); err != nil {
				return err
			}
			if err := sw.AppendSyncBatch(context.Background(), store.SyncBatch{Stream: id, WasHash: syncverify.Genesis, Records: recs, HeadCount: int64(len(recs)),
				HeadHash: head, Frontier: syncstream.Hex(acc.Frontier())}); err != nil {
				return err
			}
		}
		_, err := sw.AddSyncCheckpoint(context.Background(), store.SyncCheckpoint{Stream: "copy", Size: int64(len(recs)), Root: fmt.Sprintf("%x", tree.Hash()), Note: string(cp)}, int64(len(recs)))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	var src, cpy bytes.Buffer
	if code := chainVerify(context.Background(), []string{"--file", extended}, &src, &bytes.Buffer{}); code != 0 {
		t.Fatal(code)
	}
	if code := chainVerify(context.Background(), []string{"--stream", "copy", "--dsn", dsn}, &cpy, &bytes.Buffer{}); code != 0 || cpy.String() != src.String() {
		t.Fatalf("copy %d %q, source %q", code, cpy.String(), src.String())
	}
	// A read-only command may be newer than the schema: on a table without the readers column (migration 7) it still reads.
	old, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(context.Background(), `ALTER TABLE clearance_sync_streams DROP COLUMN readers`); err != nil {
		t.Fatal(err)
	}
	_ = old.Close(context.Background())
	code, out, errs := runCLI("verify", "--stream", "copy", "--dsn", dsn)
	if code != 0 || !strings.Contains(out, "ok: the chain verifies and all 8 records are attested") {
		t.Fatalf("verify: %d %q %q", code, out, errs)
	}
	// Records that arrived and no checkpoint covers are received, not verified: exit 2.
	if code, out, _ := runCLI("verify", "--stream", "bare", "--dsn", dsn); code != 2 || !strings.Contains(out, "NOT ATTESTED: 0 of 8") {
		t.Fatalf("bare: %d %q", code, out)
	}
	if code, _, errs := runCLI("verify", "--stream", "nope", "--dsn", dsn); code != 1 || !strings.Contains(errs, "not registered") {
		t.Fatalf("unknown: %d %q", code, errs)
	}
	t.Setenv("CLEARANCE_DSN", "")
	if code, _, _ := runCLI("verify", "--stream", "copy"); code != 2 {
		t.Fatalf("no dsn: %d", code)
	}
	// One byte of a stored record altered: both fail, naming the record.
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(context.Background(), `UPDATE clearance_sync_records SET record = convert_to(replace(convert_from(record, 'UTF8'), 'model.call', 'model.calm'), 'UTF8') WHERE stream = 'copy' AND seq = 5`); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runCLI("chain", "verify", "--stream", "copy", "--dsn", dsn); code != 1 || !strings.Contains(out, "record 5") {
		t.Fatalf("chain verify of a tampered copy: %d %q", code, out)
	}
	if code, out, _ := runCLI("verify", "--stream", "copy", "--dsn", dsn); code != 1 || !strings.Contains(out, "FAIL: record 5") || !strings.Contains(out, ": 5 records") {
		t.Fatalf("verify of a tampered copy: %d %q", code, out)
	}
}
