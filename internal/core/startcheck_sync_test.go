package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/store/pg"
	"github.com/jfillman/clearance/internal/syncsend"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// startReceiver is a receiver of one stream that takes every batch, and answers 503 while it is busy.
type startReceiver struct {
	srv *httptest.Server

	mu   sync.Mutex
	busy bool
	head syncverify.Head
	all  int // every request
	took int // batches and checkpoints it accepted
}

func newStartReceiver(t *testing.T) *startReceiver {
	r := &startReceiver{head: syncverify.Head{Hash: syncverify.Genesis}}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.all++
		if r.busy {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if q.Method == http.MethodPost {
			r.took++
		}
		if strings.HasSuffix(q.URL.Path, "/sync/records") {
			var b struct {
				Records []struct {
					Hash string `json:"hash"`
				} `json:"records"`
			}
			if err := json.NewDecoder(q.Body).Decode(&b); err != nil || len(b.Records) == 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			r.head = syncverify.Head{Count: r.head.Count + int64(len(b.Records)), Hash: b.Records[len(b.Records)-1].Hash}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"stream": "site-a", "head": r.head, "attested_count": 0})
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *startReceiver) setBusy(v bool) { r.mu.Lock(); r.busy = v; r.mu.Unlock() }
func (r *startReceiver) counts() (head int64, all, took int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.head.Count, r.all, r.took
}

// A witness makes its finding while the core serves and the sync sender has a backlog: the sender stops, and not one more
// record of the second history reaches the receiver.
func TestALateFindingStopsTheSyncSender(t *testing.T) {
	for _, binding := range []string{syncsend.BindingNone, syncsend.BindingCheckpoint} {
		t.Run(binding, func(t *testing.T) {
			r := newStartRig(t, "wa", "wb")
			held := r.grow(r.dsn, 2, startOpt{})
			backup := r.snapshot()
			r.grow(r.dsn, 3, startOpt{})
			teller, other := r.ws[0], r.ws[1]
			// other answers late, as on a busy machine. Until it has, the only answer the core knows is the teller's failure, and
			// it appends a ledger.state record that nobody posted: the lengths below are lower bounds for that reason.
			free := other.hold(uint64(held))
			t.Cleanup(free)
			teller.down.Store(true)
			other.set(r.fresh(other)) // it lost its state, so it cosigns the second history: the quorum is one of the two

			rc := newStartReceiver(t)
			tok := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(tok, []byte("test-token"), 0o600); err != nil {
				t.Fatal(err)
			}
			c := r.run(backup, startOpt{sync: &syncsend.Config{URL: rc.srv.URL, Stream: "site-a", Binding: binding, TokenFile: tok, Interval: time.Second}})
			write := func() int64 {
				if code := c.post(); code != 200 {
					t.Fatalf("a write: %d", code)
				}
				_, rd := c.readyz()
				n := rd.Head + 1
				time.AfterFunc(300*time.Millisecond, free)
				c.until("the second history to be witnessed", func(_ int, s startReady) bool { return s.Ledger.Witnessed >= n })
				return n
			}
			n := write()
			for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				if held, _, _ := rc.counts(); held >= n { // the sender works, before the finding
					break
				}
				if time.Now().After(end) {
					t.Fatal("the sender sent nothing before the finding: the test would be vacuous")
				}
			}
			rc.setBusy(true)
			write() // the backlog
			_, before, _ := rc.counts()
			for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				if _, all, _ := rc.counts(); all > before { // refused at least once: the sender retries every second
					break
				}
				if time.Now().After(end) {
					t.Fatal("the sender did not try the backlog")
				}
			}
			teller.down.Store(false)
			c.until("the finding", func(code int, s startReady) bool { return code == 503 && s.State == "chain-suspect" })
			time.Sleep(300 * time.Millisecond) // a request that was already on its way
			held, all, took := rc.counts()
			rc.setBusy(false)
			time.Sleep(3500 * time.Millisecond) // three of the sender's retries
			if h, a, k := rc.counts(); h != held || a != all || k != took {
				t.Fatalf("after the finding the receiver got %d more requests, and holds %d records instead of %d", a-all, h, held)
			}
		})
	}
}

// The records are gone for good: the ledger is turned off and the marker cleared, and the core accepts writes. With the ledger
// on again the witness finds the loss again. Once the chain has grown past what the witness holds, its answer cannot tell the
// two apart by size: the core starts, and the witness refuses the next checkpoint.
func TestALostTailWorksOnWithTheLedgerOff(t *testing.T) {
	r := newStartRig(t, "wa")
	r.grow(r.dsn, 2, startOpt{})
	backup := r.snapshot()
	held := r.grow(r.dsn, 6, startOpt{})

	suspect := func(o startOpt) {
		t.Helper()
		c := r.run(backup, o)
		if code, rd := c.readyz(); code != 503 || rd.State != "chain-suspect" || c.post() != 503 {
			t.Fatalf("%d %+v", code, rd)
		}
		c.stop()
	}
	clear := func() {
		t.Helper()
		if ms, err := pg.ClearChainSuspect(t.Context(), backup, pg.Options{}, "ops", "the records are lost"); err != nil || len(ms) != 1 {
			t.Fatalf("%v %v", ms, err)
		}
	}
	working := func(writes int) {
		t.Helper()
		c := r.run(backup, startOpt{off: true})
		if code, rd := c.readyz(); code != 200 || rd.State != "" {
			t.Fatalf("the ledger off: %d %+v", code, rd)
		}
		for range writes {
			if code := c.post(); code != 200 {
				t.Fatalf("a write with the ledger off: %d", code)
			}
		}
		c.stop()
	}
	suspect(startOpt{})
	suspect(startOpt{off: true}) // the ledger off alone is not enough: the marker stands
	clear()
	working(1)
	if n := sqlText(t, backup, `SELECT count(*)::text FROM clearance_chain_suspect WHERE NOT recorded`); n != "0" {
		t.Fatalf("%s clears are not in the chain", n)
	}
	suspect(startOpt{}) // on again: found again
	clear()
	working(int(held))

	c := r.run(backup, startOpt{})
	if code, _ := c.readyz(); code != 200 || c.post() != 200 {
		t.Fatalf("a chain longer than the witness's: %d", code)
	}
	c.until("the witness's refusal", func(code int, s startReady) bool { return code == 200 && s.Ledger.State == "witness-rejected" })
	if got := r.ws[0].size(); got != uint64(held) {
		t.Fatalf("the witness moved to %d", got)
	}
	if n := sqlText(t, backup, `SELECT (max(size) < `+fmt.Sprint(held)+`)::text FROM clearance_ledger_checkpoints`); n != "true" {
		t.Fatal("a checkpoint past the witness's was stored")
	}
}
