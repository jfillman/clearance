package server_test

// The cost of accepting a mirrored batch on the whole request (SC-10). This file uses nothing of the stream index, so that
// the same file measures a tree without it: see BenchmarkSyncBatch500Request.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/syncrecv"
)

// growBench seals n more records of a gateway's session, about 1 KiB each, with the members most records carry, so that
// each takes the usual entries in the index's B-trees.
func growBench(b *testing.B, s *sender, n int) {
	b.Helper()
	head := evidence.Start
	if len(s.recs) > 0 {
		head = evidence.Checkpoint{Count: int64(len(s.recs)), Head: s.recs[len(s.recs)-1]["hash"].(string)}
	}
	for range n {
		k := head.Count
		event := map[string]any{"ts": fmt.Sprintf("2026-11-01T%02d:%02d:%02dZ", k/3600%24, k/60%60, k%60), "tool": "repo.pr.open",
			"session": fmt.Sprintf("s-%d", k/50), "task_id": fmt.Sprintf("t-%d", k/20), "trace_id": fmt.Sprintf("%032x", k/5),
			"agent": fmt.Sprintf("agent-%d", k%5), "app": fmt.Sprintf("app-%d", k%7), "principal": fmt.Sprintf("user:p%d", k%11),
			"decision": "allow", "rule": fmt.Sprintf("R%03d", k%13), "args_sha256": strings.Repeat("a", 64), "result": strings.Repeat("d", 300)}
		if k%10 == 0 {
			event["scope"] = fmt.Sprintf("aws:%d", k%4)
		}
		rec, _, err := evidence.Seal(head, event, senderWriter)
		if err != nil {
			b.Fatal(err)
		}
		s.recs = append(s.recs, rec)
		head = evidence.Checkpoint{Count: k + 1, Head: rec["hash"].(string)}
	}
}

// The time of one POST /v1/sync/records of 500 records (the default limit) on a stream bound by checkpoint, over Postgres:
// reading and verifying the batch, storing it and the receiver's own record. Making the batch is not timed. SC-10 asks
// before going on if this takes more than twice as long with the index.
//
// With the index, on this tree:
//
//	go test -run '^$' -bench '^BenchmarkSyncBatch500Request$' -benchtime 40x -count 3 ./internal/server
//
// Without it: the same command in a checkout of a commit that has no migration "sync-index" (fd566545, the head of #619 this
// branch merged), with this one file copied into its internal/server. The "index rows" the run logs tell the two apart.
func BenchmarkSyncBatch500Request(b *testing.B) {
	dsn := pgDSN(b)
	cfg := syncConfig(b, dsn, &syncrecv.Config{RequestsPerSecond: syncrecv.CeilingRate, BytesPerSecond: syncrecv.CeilingRate})
	c, err := core.Build(context.Background(), cfg, nil, quiet) // the real clock: the rate limiter refills
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(c.Close)
	srv := httptest.NewServer(c.Server.Handler())
	b.Cleanup(srv.Close)
	s := newSender(b, "site-a-log")

	call := func(method, path, token string, body []byte) (int, []byte) {
		req, err := http.NewRequest(method, srv.URL+path, bytes.NewReader(body))
		if err != nil {
			b.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := srv.Client().Do(req)
		if err != nil {
			b.Fatal(err)
		}
		defer resp.Body.Close()
		out, err := io.ReadAll(resp.Body)
		if err != nil {
			b.Fatal(err)
		}
		return resp.StatusCode, out
	}
	encode := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			b.Fatal(err)
		}
		return raw
	}
	status, out := call("PUT", "/v1/sync/streams/site-a", adminTok,
		encode(map[string]any{"origin": s.origin, "vkeys": []string{s.vkey}, "principals": []string{writerA}, "binding": "checkpoint"}))
	if status != http.StatusCreated {
		b.Fatalf("register: %d %s", status, out)
	}

	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		from := len(s.recs)
		growBench(b, s, 500)
		body := encode(s.batch("site-a", from, from+500, from+500))
		b.SetBytes(int64(len(body)))
		b.StartTimer()
		if status, out = call("POST", "/v1/sync/records", writerA, body); status != http.StatusOK {
			b.Fatalf("batch at %d: %d %s", from, status, out)
		}
	}
	b.StopTimer()

	conn := pgConn(b, dsn)
	var held, indexed int
	var has bool
	if err := conn.QueryRow(context.Background(), `SELECT count(*), to_regclass('clearance_sync_index') IS NOT NULL FROM clearance_sync_records`).
		Scan(&held, &has); err != nil {
		b.Fatal(err)
	}
	if held != len(s.recs) {
		b.Fatalf("held %d of %d records", held, len(s.recs))
	}
	if has {
		if err := conn.QueryRow(context.Background(), `SELECT count(*) FROM clearance_sync_index`).Scan(&indexed); err != nil {
			b.Fatal(err)
		}
		if indexed != held { // or the time is not the index's
			b.Fatalf("indexed %d of %d records", indexed, held)
		}
	}
	b.Logf("records %d, index rows %d", held, indexed)
}
