package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/syncrecv"
)

// The sync.accepted record of a batch is in the receiver's own chain, so its own ledger (log, witness and checkpoint) covers
// it: it reaches the checkpointed assurance like any record the core wrote.
func TestSyncAcceptedRecordIsCheckpointedByTheReceiversLedger(t *testing.T) {
	skey, _, cosig, err := ledger.GenerateKey("recv-ledger")
	if err != nil {
		t.Fatal(err)
	}
	sg, vk, err := f_note.NewEd25519SignerVerifier(skey)
	if err != nil {
		t.Fatal(err)
	}
	wskey, _, wcosig, err := ledger.GenerateKey("lab-witness")
	if err != nil {
		t.Fatal(err)
	}
	_ = cosig
	ws, err := f_note.NewSignerForCosignatureV1(wskey)
	if err != nil {
		t.Fatal(err)
	}
	w, err := ledger.NewWitness(ws, []note.Verifier{vk}, "")
	if err != nil {
		t.Fatal(err)
	}
	wsrv := httptest.NewServer(http.HandlerFunc(w.ServeHTTP))
	t.Cleanup(wsrv.Close)
	dir, err := os.MkdirTemp("", "sync-ledger-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { time.Sleep(200 * time.Millisecond); _ = os.RemoveAll(dir) })
	lcfg := ledger.Config{Log: ledger.LogConfig{Dir: dir, Key: ledger.LogKey{Signer: sg, Verifiers: []note.Verifier{vk}},
		Policy:             []byte(fmt.Sprintf("witness lab %s %s\nquorum lab\n", wcosig, wsrv.URL)),
		CheckpointInterval: 200 * time.Millisecond, WitnessTimeout: 2 * time.Second, BatchAge: 20 * time.Millisecond},
		Tier3Wait: true, StallAfter: 3 * time.Second, PollEvery: 50 * time.Millisecond}
	// The batch is accepted by a receiver with no ledger, which is then restarted with one: the ledger levels its log to the
	// chain it finds (a log that starts on an empty chain is the ledger's own corner and not what this is about).
	dsn := pgDSN(t)
	src := newSender(t, "lab-log").grow(120, "lab")
	pre := newSyncLab(t, dsn, &syncrecv.Config{MaxRecords: 100})
	pre.register("lab", src, store.SyncBindingCheckpoint, nil).is(t, 201, "")
	pre.push("lab", src.batch("lab", 0, 100, 120)).is(t, 200, "")
	pre.core.Close()

	cfg := syncConfig(t, dsn, &syncrecv.Config{MaxRecords: 100})
	cfg.Ledger = &lcfg
	c, err := core.Build(context.Background(), cfg, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Loops(ctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	l := &syncLab{fixture: &fixture{t: t, core: c}, clock: &syncClock{}}
	var seq int64 = -1
	for _, r := range l.fixture.records() {
		if r["tool"] == "sync.accepted" {
			seq, _ = r["seq"].(json.Number).Int64()
		}
	}
	if seq < 0 {
		t.Fatal("no sync.accepted record")
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		a, err := c.Store.Assurance(context.Background(), seq)
		if err == nil && a == store.AssuranceCheckpointed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sync.accepted (seq %d) is %q, never checkpointed", seq, a)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
