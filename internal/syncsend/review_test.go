package syncsend_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/syncsend"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// truncate makes the receiver hold only the first n records, as if restored from an older copy.
func truncate(t testing.TB, rc *receiver, c *chain, n int) {
	t.Helper()
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.hashes = rc.hashes[:n]
	rc.acc, _ = syncverify.NewAccumulator(syncverify.Frontier{})
	for _, h := range rc.hashes {
		_ = rc.acc.Add(h)
	}
	recs, _ := c.st.Records(bg, int64(n-1), 1)
	rc.head = syncverify.Head{Count: int64(n), Hash: recs[0]["hash"].(string)}
	rc.attested = 0
}

func writeCursor(t testing.TB, c *chain, path string, count int64) {
	t.Helper()
	recs, _ := c.st.Records(bg, count-1, 1)
	raw, _ := json.Marshal(map[string]any{"stream": stream, "count": count, "hash": recs[0]["hash"]})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The status is read without authentication, so it says how a request failed and never where.
func TestTheStatusNamesNoAddress(t *testing.T) {
	c := newChain(t, false)
	c.add(3, 0)
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL
	dead.Close()
	s, err := syncsend.New(syncsend.Config{URL: url, Stream: stream, Binding: "none", TokenFile: tokenFile(t, secret)},
		syncsend.Options{Chain: c.st, Log: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	drain(t, s)
	st := s.Status()
	host := strings.TrimPrefix(url, "http://")
	if st.State != syncsend.StateBackoff || st.LastError == "" || strings.Contains(st.LastError, "127.0.0.1") || strings.Contains(st.LastError, host) {
		t.Fatalf("status %+v", st)
	}
}

// What the receiver writes in a refusal (a message, a code of its own) is not copied into the status.
func TestTheReceiversWordsStayOutOfTheStatus(t *testing.T) {
	c := newChain(t, false)
	c.add(3, 0)
	rc := newReceiver(t, "none")
	rc.always = func(w http.ResponseWriter, _ *http.Request) bool {
		rc.reply(w, 200, map[string]any{"stream": stream, "accepted": 0, "skipped": 0, "head": syncverify.Start(), "attested_count": 0,
			"stopped": map[string]any{"index": 0, "seq": 0, "code": "host-10.0.0.5-down", "message": "database at 10.0.0.5 refused", "retryable": false}})
		return true
	}
	s := newSender(t, c, rc, nil)
	if _, done := drain(t, s); !done {
		t.Fatalf("status %+v", s.Status())
	}
	raw, _ := json.Marshal(s.Status())
	if strings.Contains(string(raw), "10.0.0.5") || s.Status().StoppedCode != "refused" {
		t.Fatalf("status %s", raw)
	}
}

// A Retry-After on the stream read is waited out: the cursor is not a way past it.
func TestRetryAfterOnTheStreamReadBeatsTheCursor(t *testing.T) {
	c := newChain(t, false)
	c.add(10, 0)
	rc := newReceiver(t, "none")
	cursor := filepath.Join(t.TempDir(), "cursor.json")
	writeCursor(t, c, cursor, 5)
	rc.getStatus, rc.getRetryAfter = http.StatusServiceUnavailable, "9"
	s := newSender(t, c, rc, func(cfg *syncsend.Config) { cfg.CursorFile = cursor })
	d, done := drain(t, s)
	if done || d != 9*time.Second || len(rc.posts) != 0 {
		t.Fatalf("delay %v done %v posts %d", d, done, len(rc.posts))
	}
}

// A record that fits the request limit once encoded is sent, whatever the estimate for a checkpoint and proof says.
func TestOneLargeRecordThatFitsIsSent(t *testing.T) {
	c := newChain(t, false)
	c.add(3, 52000)
	rc := newReceiver(t, "none")
	s := newSender(t, c, rc, func(cfg *syncsend.Config) { cfg.MaxBody = 64 << 10 })
	if _, done := drain(t, s); done {
		t.Fatalf("stopped: %+v", s.Status())
	}
	wantHead(t, rc, c)
	if len(rc.posts) != 3 {
		t.Fatalf("%d batches, want one per record", len(rc.posts))
	}
}

// A receiver that already holds records past a replayed batch answers its own head; the sender checks it and takes it.
func TestAReceiverHeadBeyondTheBatchIsTaken(t *testing.T) {
	c := newChain(t, false)
	c.add(100, 0)
	rc := newReceiver(t, "none")
	drain(t, newSender(t, c, rc, nil))
	wantHead(t, rc, c)
	cursor := filepath.Join(t.TempDir(), "cursor.json")
	writeCursor(t, c, cursor, 50)
	rc.getStatus = http.StatusServiceUnavailable
	first := len(rc.posts)
	s := newSender(t, c, rc, func(cfg *syncsend.Config) { cfg.CursorFile = cursor; cfg.MaxRecords = 25 })
	if _, done := drain(t, s); done {
		t.Fatalf("stopped: %+v", s.Status())
	}
	if st := s.Status(); st.Sent != 100 || st.State != syncsend.StateCurrent || st.Refusals != 0 {
		t.Fatalf("status %+v", st)
	}
	if len(rc.posts) != first+1 {
		t.Fatalf("%d batches sent, want one replayed", len(rc.posts)-first)
	}
}

// A checkpoint stream never sends a batch that may start behind the receiver's head: with the stream read throttled, a
// cursor behind the held head is not used, the sender waits out the Retry-After, and sends nothing until the head is confirmed.
func TestACheckpointStreamDoesNotSendFromACursorBehindTheHead(t *testing.T) {
	c := newChain(t, true)
	c.add(100, 0)
	c.witnessed()
	rc := newReceiver(t, "checkpoint", c.vkey)
	drain(t, newSender(t, c, rc, func(cfg *syncsend.Config) { cfg.MaxRecords = 25 }))
	wantHead(t, rc, c)
	cursor := filepath.Join(t.TempDir(), "cursor.json")
	writeCursor(t, c, cursor, 50)
	rc.getStatus, rc.getRetryAfter = http.StatusServiceUnavailable, "9"
	first := len(rc.posts)
	s := newSender(t, c, rc, func(cfg *syncsend.Config) { cfg.CursorFile = cursor; cfg.MaxRecords = 25 })
	if d, done := drain(t, s); done || d != 9*time.Second || len(rc.posts) != first {
		t.Fatalf("delay %v done %v, %d batches sent from the cursor", d, done, len(rc.posts)-first)
	}
	rc.getStatus = 0
	if _, done := drain(t, s); done {
		t.Fatalf("stopped: %+v", s.Status())
	}
	if st := s.Status(); st.State != syncsend.StateCurrent || st.Sent != 100 || st.Refusals != 0 || len(rc.posts) != first {
		t.Fatalf("status %+v, %d batches", st, len(rc.posts)-first)
	}
}

// A path may hold an encoded #; a bare one in the base URL is refused.
func TestBaseURLFragmentDelimiter(t *testing.T) {
	c := newChain(t, false)
	if _, err := syncsend.New(syncsend.Config{URL: "https://r.example.invalid/a%23b", Stream: stream, Binding: "none"}, syncsend.Options{Chain: c.st}); err != nil {
		t.Fatal(err)
	}
	if _, err := syncsend.New(syncsend.Config{URL: "https://r.example.invalid/a#", Stream: stream, Binding: "none"}, syncsend.Options{Chain: c.st}); err == nil {
		t.Fatal("accepted a URL with a fragment delimiter")
	}
}

// Past the gap limit the sender forgets its head and asks the receiver again after the wait.
func TestTooManyGapsMakeTheSenderAskAgain(t *testing.T) {
	c := newChain(t, false)
	c.add(5, 0)
	rc := newReceiver(t, "none")
	rc.always = func(w http.ResponseWriter, _ *http.Request) bool {
		rc.refuse(w, 409, syncverify.CodeGap, "gap", map[string]any{"head": syncverify.Start()})
		return true
	}
	s := newSender(t, c, rc, nil)
	d, done := drain(t, s)
	if done || d <= 0 || rc.gets != 1 {
		t.Fatalf("delay %v done %v gets %d", d, done, rc.gets)
	}
	drain(t, s)
	if rc.gets != 2 {
		t.Fatalf("the sender did not ask the receiver again: %d reads", rc.gets)
	}
}

// A checkpoint the receiver says is ahead of its records: the sender takes the receiver's head and sends what it lacks.
func TestAheadOfRecordsRewindsTheSender(t *testing.T) {
	c := newChain(t, true)
	c.add(40, 0)
	c.witnessed()
	rc := newReceiver(t, "none", c.vkey)
	cursor := filepath.Join(t.TempDir(), "cursor.json")
	withCursor := func(cfg *syncsend.Config) { cfg.CursorFile = cursor }
	drain(t, newSender(t, c, rc, withCursor))
	wantHead(t, rc, c)

	truncate(t, rc, c, 20)
	rc.getStatus = http.StatusServiceUnavailable // the new sender resumes from its cursor, at 40
	s := newSender(t, c, rc, withCursor)
	if _, done := drain(t, s); done {
		t.Fatalf("stopped: %+v", s.Status())
	}
	wantHead(t, rc, c)
	if st := s.Status(); st.State != syncsend.StateCurrent || st.Refusals != 0 {
		t.Fatalf("status %+v", st)
	}
}
