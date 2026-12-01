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
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/syncrecv"
)

// killStore ends the whole process at the chosen point of the first write: "before-commit" after the entries were appended in
// the transaction and before it commits, "after-commit" once the commit has returned and before the response is written.
type killStore struct {
	store.Store
	mode string
}

func (k *killStore) Atomic(ctx context.Context, fn func(tx store.Tx) error) error {
	err := k.Store.Atomic(ctx, func(tx store.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		if k.mode == "before-commit" {
			os.Exit(9)
		}
		return nil
	})
	if err == nil && k.mode == "after-commit" {
		os.Exit(9)
	}
	return err
}

// TestSyncChildProcess is the receiver the kill test starts as a child process: a core on the database it is given, serving
// the entries route, that dies at the point it is told to. It does nothing unless the parent started it.
func TestSyncChildProcess(t *testing.T) {
	dsn, mode := os.Getenv("CLEARANCE_SYNC_CHILD_DSN"), os.Getenv("CLEARANCE_SYNC_CHILD_KILL")
	if dsn == "" {
		t.Skip("started by TestSyncKillBetweenCommitAndResponse")
	}
	cfg := syncConfig(t, dsn, &syncrecv.Config{})
	c, err := core.Build(context.Background(), cfg, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(context.Background(), server.Options{Store: &killStore{Store: c.Store, mode: mode}, Engine: c.Engine,
		Auth: core.DevAuthenticator(), Providers: cfg.Providers, Version: "test", Log: quiet, SyncReceive: &syncrecv.Config{}})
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

// The process is killed between the commit and the response, or before the commit, and the sender retries against a core
// that has restarted on the same database: each key is one record, whichever way it died, and the chain verifies.
func TestSyncKillBetweenCommitAndResponse(t *testing.T) {
	for _, mode := range []string{"after-commit", "before-commit"} {
		t.Run(mode, func(t *testing.T) {
			dsn := pgDSN(t) // skipped without CLEARANCE_TEST_DSN
			cmd := exec.Command(os.Args[0], "-test.run=^TestSyncChildProcess$", "-test.count=1")
			cmd.Env = append(os.Environ(), "CLEARANCE_SYNC_CHILD_DSN="+dsn, "CLEARANCE_SYNC_CHILD_KILL="+mode)
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cmd.Process.Kill() })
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
				t.Fatalf("the child did not start: %s", stderr.String())
			}
			raw, _ := json.Marshal(map[string]any{"provider": provName, "entries": batch(10, "kill")})
			send := func(url string) (*http.Response, error) {
				req, _ := http.NewRequest("POST", url+server.SyncEntriesPath, bytes.NewReader(raw))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+appender)
				return (&http.Client{Timeout: 30 * time.Second}).Do(req)
			}
			if resp, err := send(base); err == nil {
				resp.Body.Close()
				t.Fatalf("the response arrived (%d) from a process that was to die", resp.StatusCode)
			}
			waitErr := cmd.Wait()
			if ee, ok := waitErr.(*exec.ExitError); !ok || ee.ExitCode() != 9 {
				t.Fatalf("the child ended with %v, want exit 9 (killed at %s)", waitErr, mode)
			}

			// The restarted core, on the same database, sees what the dead one committed and nothing it did not.
			l := newSyncLab(t, dsn, &syncrecv.Config{})
			want := 10
			if mode == "before-commit" {
				want = 0
			}
			if n := l.tools()["audit.event"]; n != want {
				t.Fatalf("after the kill %s: %d records, want %d", mode, n, want)
			}
			resp, err := send(l.srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			acked, entries, stopped := ackedOf(t, mustJSON(t, body))
			if resp.StatusCode != 200 || acked != 10 || stopped != nil {
				t.Fatalf("retry: %d %s", resp.StatusCode, body)
			}
			for _, e := range entries {
				if dup := e.(map[string]any)["duplicate"]; dup != (mode == "after-commit") {
					t.Fatalf("retry entry %v: duplicate should be %v", e, mode == "after-commit")
				}
			}
			keys := map[string]int{}
			for _, r := range l.records() {
				if r["tool"] == "audit.event" {
					keys[r["source"].(map[string]any)["event_id"].(string)]++
				}
			}
			if len(keys) != 10 {
				t.Fatalf("%d keys held, want 10", len(keys))
			}
			for k, n := range keys {
				if n != 1 {
					t.Errorf("key %s is %d records", k, n)
				}
			}
			if ok, bad := evidence.Verify(l.records()); !ok {
				t.Fatalf("the chain breaks at %d", bad)
			}
			// And a second retry changes nothing.
			if resp2, err := send(l.srv.URL); err != nil {
				t.Fatal(err)
			} else {
				resp2.Body.Close()
			}
			if n := l.tools()["audit.event"]; n != 10 {
				t.Fatalf("%d records after a second retry", n)
			}
		})
	}
}
