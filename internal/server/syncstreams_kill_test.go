package server_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/syncrecv"
)

// killStreamStore ends the whole process at the chosen point of the second write (the first is the stream's registration):
// "before-commit" after the batch was written in the transaction and before it commits, "after-commit" once the commit has
// returned and before the response is written.
type killStreamStore struct {
	store.Store
	store.SyncReader
	mode  string
	calls atomic.Int32
}

func (k *killStreamStore) Atomic(ctx context.Context, fn func(tx store.Tx) error) error {
	kill := k.calls.Add(1) == 2
	err := k.Store.Atomic(ctx, func(tx store.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		if kill && k.mode == "before-commit" {
			os.Exit(9)
		}
		return nil
	})
	if err == nil && kill && k.mode == "after-commit" {
		os.Exit(9)
	}
	return err
}

// lockedBuffer is a buffer the child's stderr is copied into while the test reads it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// TestSyncStreamChildProcess is the receiver the kill test starts as a child process. It does nothing unless the parent started it.
func TestSyncStreamChildProcess(t *testing.T) {
	dsn, mode := os.Getenv("CLEARANCE_SYNC_CHILD_DSN"), os.Getenv("CLEARANCE_SYNC_CHILD_KILL")
	if dsn == "" || os.Getenv("CLEARANCE_SYNC_CHILD_STREAMS") == "" {
		t.Skip("started by TestSyncStreamKill")
	}
	cfg := syncConfig(t, dsn, &syncrecv.Config{MaxRecords: 100})
	c, err := core.Build(context.Background(), cfg, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(context.Background(), server.Options{Store: &killStreamStore{Store: c.Store, SyncReader: c.Store.(store.SyncReader), mode: mode},
		Engine: c.Engine, Auth: core.DevAuthenticator(), Providers: cfg.Providers, Version: "test", Log: quiet,
		SyncReceive: &syncrecv.Config{MaxRecords: 100}, SyncAdmins: cfg.Gate.Admins})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("ADDR", ln.Addr())
	_ = http.Serve(ln, srv.Handler())
}

// The process is killed before the commit or between the commit and the response of a batch, and the sender retries against
// a core that has restarted on the same database: a batch is all or nothing, the chain verifies, the retry leaves one copy of
// every record and one sync.accepted record, and a second retry changes nothing.
func TestSyncStreamKill(t *testing.T) {
	for _, mode := range []string{"after-commit", "before-commit"} {
		t.Run(mode, func(t *testing.T) {
			dsn := pgDSN(t)
			src := newSender(t, "lab-log").grow(200, "lab")
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute) // covers the child's start and the batch request
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSyncStreamChildProcess$", "-test.count=1")
			cmd.Env = append(os.Environ(), "CLEARANCE_SYNC_CHILD_DSN="+dsn, "CLEARANCE_SYNC_CHILD_KILL="+mode, "CLEARANCE_SYNC_CHILD_STREAMS=1")
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr lockedBuffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			var once sync.Once
			var waitErr error
			wait := func() error { once.Do(func() { waitErr = cmd.Wait() }); return waitErr }
			t.Cleanup(func() { cancel(); _ = wait() }) // every path after Start reaps the child
			addr := make(chan string, 1)
			go func() {
				sc := bufio.NewScanner(out)
				for sc.Scan() {
					if a, ok := strings.CutPrefix(sc.Text(), "ADDR "); ok {
						addr <- a
					}
				}
			}()
			var base string
			select {
			case a := <-addr:
				base = "http://" + a
			case <-time.After(60 * time.Second):
				cancel()
				_ = wait()
				t.Fatalf("the child did not start: %s", stderr.String())
			}
			do := func(url, method, path, token string, body any) (*http.Response, error) {
				raw, _ := json.Marshal(body)
				req, _ := http.NewRequest(method, url+path, bytes.NewReader(raw))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+token)
				return (&http.Client{Timeout: 30 * time.Second}).Do(req)
			}
			reg, err := do(base, "PUT", "/v1/sync/streams/lab", adminTok, map[string]any{"origin": "lab-log", "vkeys": []string{src.vkey},
				"principals": []string{writerA}, "binding": "checkpoint"})
			if err != nil || reg.StatusCode != 201 {
				t.Fatalf("registration: %v %v", reg, err)
			}
			reg.Body.Close()
			batch := src.batch("lab", 0, 100, 200)
			if resp, err := do(base, "POST", "/v1/sync/records", writerA, batch); err == nil {
				resp.Body.Close()
				t.Fatalf("the response arrived (%d) from a process that was to die", resp.StatusCode)
			}
			werr := wait()
			if ee, ok := werr.(*exec.ExitError); !ok || ee.ExitCode() != 9 {
				t.Fatalf("the child ended with %v, want exit 9 (killed at %s)", werr, mode)
			}

			// The restarted core sees what the dead one committed and nothing it did not: the whole batch, or none of it.
			l := newSyncLab(t, dsn, &syncrecv.Config{MaxRecords: 100})
			want := 100
			if mode == "before-commit" {
				want = 0
			}
			st := l.stream("lab")
			if st.HeadCount != int64(want) || l.tools()["sync.accepted"] != map[bool]int{true: 1, false: 0}[want > 0] {
				t.Fatalf("after the kill %s: head %d, %d sync.accepted", mode, st.HeadCount, l.tools()["sync.accepted"])
			}
			l.verifyOK("lab")
			l.chainOK()
			// The retry: an acked-and-lost batch is skipped, a lost one is stored; a second retry changes nothing.
			a := l.push("lab", batch).is(t, 200, "")
			if a.num(t, "accepted") != want*0+100-want || a.num(t, "skipped") != want || a.head(t) != 100 || a.num(t, "attested_count") != 100 {
				t.Fatalf("retry: %s", a.raw)
			}
			a = l.push("lab", batch).is(t, 200, "")
			if a.num(t, "accepted") != 0 || a.num(t, "skipped") != 100 {
				t.Fatalf("second retry: %s", a.raw)
			}
			if n := l.tools()["sync.accepted"]; n != 1 {
				t.Fatalf("%d sync.accepted records", n)
			}
			l.push("lab", src.batch("lab", 100, 200, 200)).is(t, 200, "")
			l.verifyOK("lab")
			got, _ := l.rd().SyncRecords(context.Background(), "lab", 0, 1000)
			if len(got) != 200 {
				t.Fatalf("%d records", len(got))
			}
			seen := map[int64]int{}
			for _, r := range got {
				seen[r.Seq]++
			}
			for seq, n := range seen {
				if n != 1 {
					t.Errorf("record %d is held %d times", seq, n)
				}
			}
			if ok, bad := evidence.Verify(l.fixture.records()); !ok {
				t.Fatalf("the receiver's chain breaks at %d", bad)
			}
			_ = io.Discard
		})
	}
}
