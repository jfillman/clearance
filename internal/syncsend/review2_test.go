package syncsend_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/syncsend"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// A records POST whose answer is lost may have been committed: a checkpoint stream reads the receiver's head again before it
// sends, and never resends from the old head.
func TestALostResponseIsFollowedByAReadOfTheHead(t *testing.T) {
	c := newChain(t, true)
	c.add(50, 0)
	c.witnessed()
	rc := newReceiver(t, "checkpoint", c.vkey)
	rc.dropNext = true
	s := newSender(t, c, rc, func(cfg *syncsend.Config) { cfg.MaxRecords = 25 })
	d, done := drain(t, s)
	if done || d <= 0 || s.Status().State != syncsend.StateBackoff {
		t.Fatalf("delay %v done %v: %+v", d, done, s.Status())
	}
	// The receiver's handler may still be finishing when the connection drops: read its state under its lock.
	if posts, head, _ := rc.snapshot(); len(posts) != 1 || head.Count != 25 {
		t.Fatalf("the first batch was not committed: %+v, head %+v", posts, head)
	}
	rc.mu.Lock()
	gets := rc.gets
	rc.mu.Unlock()
	if _, done := drain(t, s); done {
		t.Fatalf("stopped: %+v", s.Status())
	}
	wantHead(t, rc, c)
	if rc.gets != gets+1 {
		t.Fatalf("the head was not read again (%d reads)", rc.gets-gets)
	}
	for _, p := range rc.posts[1:] {
		if p.Status != 200 || p.From < 25 {
			t.Fatalf("a batch was resent from behind the head: %+v", p)
		}
	}
	if st := s.Status(); st.Refusals != 0 || st.State != syncsend.StateCurrent {
		t.Fatalf("status %+v", st)
	}
}

// The sender's record limit defaults to the protocol ceiling, so a 100 KiB record that a receiver at the ceiling takes is sent;
// a smaller configured limit stops the sender with the reason, before anything is sent.
func TestARecordOverTheDefaultReceiverLimitIsSent(t *testing.T) {
	c := newChain(t, false)
	c.add(3, 100<<10)
	rc := newReceiver(t, "none")
	rc.lim.MaxRecordBytes = syncverify.CeilingMaxRecordBytes
	s := newSender(t, c, rc, func(cfg *syncsend.Config) { cfg.MaxBody = 1 << 20 })
	if _, done := drain(t, s); done {
		t.Fatalf("stopped: %+v", s.Status())
	}
	wantHead(t, rc, c)

	small := newReceiver(t, "none")
	s2 := newSender(t, c, small, func(cfg *syncsend.Config) { cfg.MaxBody = 1 << 20; cfg.MaxRecordBytes = 64 << 10 })
	if _, done := drain(t, s2); !done {
		t.Fatal("the sender did not stop")
	}
	st := s2.Status()
	if st.StoppedCode != syncverify.CodeInvalidRecord || !strings.Contains(st.StoppedMessage, "65536 bytes") || len(small.posts) != 0 {
		t.Fatalf("status %+v, %d batches", st, len(small.posts))
	}
	if _, err := syncsend.New(syncsend.Config{URL: "https://r.example.invalid", Stream: stream, Binding: "none", MaxRecordBytes: syncverify.CeilingMaxRecordBytes + 1},
		syncsend.Options{Chain: c.st}); err == nil {
		t.Fatal("accepted a record limit over the ceiling")
	}
}

// A batch that replays records the receiver holds and ends before its head is bound by the root of the first N records,
// not of everything held; the fake receiver computes it that way and the proof verifies.
func TestAReplayEndingBeforeTheHeadVerifiesItsProof(t *testing.T) {
	c := newChain(t, true)
	c.add(100, 0)
	c.witnessed()
	rc := newReceiver(t, "checkpoint", c.vkey)
	drain(t, newSender(t, c, rc, func(cfg *syncsend.Config) { cfg.MaxRecords = 25 }))
	wantHead(t, rc, c)

	recs, err := c.st.Records(bg, 50, 25)
	if err != nil || len(recs) != 25 {
		t.Fatal(err)
	}
	prev, _ := c.st.Records(bg, 49, 1)
	post := func(proofN int64) (int, map[string]any) {
		cons, err := c.log().ConsistencyTo(bg, proofN)
		if err != nil {
			t.Fatal(err)
		}
		raws := make([]json.RawMessage, len(recs))
		for i, r := range recs {
			raws[i], _ = canon.Canonical(r)
		}
		proof := make([]string, len(cons.Hashes))
		for i, h := range cons.Hashes {
			proof[i] = hex.EncodeToString(h)
		}
		body, _ := json.Marshal(map[string]any{"stream": stream, "from": 50, "prev_hash": prev[0]["hash"], "records": raws,
			"checkpoint": map[string]any{"note": string(cons.Checkpoint.Note), "consistency_proof": proof}})
		req, _ := http.NewRequest(http.MethodPost, rc.srv.URL+"/v1/sync/records", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+secret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		raw, _ := io.ReadAll(resp.Body)
		_ = json.Unmarshal(raw, &out)
		return resp.StatusCode, out
	}
	if status, out := post(75); status != 200 || out["skipped"] != float64(25) || out["accepted"] != float64(0) || out["attested_count"] != float64(100) {
		t.Fatalf("a replay ending at 75: %d %v", status, out)
	}
	// A proof from another size does not link root(75): refused, not stored.
	if status, out := post(74); status != 409 || out["code"] != syncverify.CodeBadProof {
		t.Fatalf("a proof from the wrong size: %d %v", status, out)
	}
}

// A checkpoint batch is all or nothing: a partial answer to one is not trusted, and the head is read again.
func TestAPartialAnswerToACheckpointBatchIsNotTrusted(t *testing.T) {
	c := newChain(t, true)
	c.add(10, 0)
	c.witnessed()
	rc := newReceiver(t, "checkpoint", c.vkey)
	rc.always = func(w http.ResponseWriter, _ *http.Request) bool {
		rc.reply(w, 200, map[string]any{"stream": stream, "accepted": 0, "skipped": 0, "head": syncverify.Start(), "attested_count": 0,
			"stopped": map[string]any{"index": 0, "seq": 0, "code": "chain-broken", "message": "x", "retryable": false}})
		return true
	}
	s := newSender(t, c, rc, nil)
	gets := rc.gets
	if d, done := drain(t, s); done || d <= 0 {
		t.Fatalf("delay %v done %v", d, done)
	}
	if st := s.Status(); st.State != syncsend.StateBackoff || st.Refusals != 0 || st.Sent != 0 {
		t.Fatalf("status %+v", st)
	}
	drain(t, s)
	if rc.gets != gets+2 {
		t.Fatalf("the head was read %d times", rc.gets-gets)
	}
}

// With no binding, a partial head is taken only if its hash is the chain's own record; any other is a fork.
func TestAPartialHeadMustBeOnThisChain(t *testing.T) {
	c := newChain(t, false)
	c.add(10, 0)
	recs, _ := c.st.Records(bg, 2, 1)
	for name, tc := range map[string]struct {
		hash string
		stop bool
	}{"its own record": {recs[0]["hash"].(string), false}, "another hash": {strings.Repeat("ab", 32), true}} {
		t.Run(name, func(t *testing.T) {
			rc := newReceiver(t, "none")
			rc.always = func(w http.ResponseWriter, _ *http.Request) bool {
				rc.reply(w, 200, map[string]any{"stream": stream, "accepted": 3, "skipped": 0, "head": syncverify.Head{Count: 3, Hash: tc.hash},
					"attested_count": 0, "stopped": map[string]any{"index": 3, "seq": 3, "code": "chain-broken", "message": "x", "retryable": true}})
				return true
			}
			s := newSender(t, c, rc, nil)
			_, done := drain(t, s)
			if done != tc.stop {
				t.Fatalf("done %v: %+v", done, s.Status())
			}
			if tc.stop && s.Status().StoppedCode != syncverify.CodeFork {
				t.Fatalf("status %+v", s.Status())
			}
			if !tc.stop && s.Status().Sent != 3 {
				t.Fatalf("status %+v", s.Status())
			}
		})
	}
}

// A receiver may send any integer as a head count, an attested count or a retry-after: none panics or wraps. A partial head
// outside [the head, the batch end] stops the sender; one equal to the head moves nothing.
func TestReceiverIntegersAreBounded(t *testing.T) {
	c := newChain(t, false)
	c.add(10, 0)
	recs, _ := c.st.Records(bg, 0, 10)
	h := func(i int) string { return recs[i]["hash"].(string) }
	for name, tc := range map[string]struct {
		count int64
		hash  string
		stop  bool
	}{
		"MinInt64":           {math.MinInt64, h(0), true},
		"negative":           {-1, h(0), true},
		"MaxInt64":           {math.MaxInt64, h(0), true},
		"one past the batch": {11, h(9), true},
		"equal to the head":  {0, syncverify.Genesis, false},
		"inside the batch":   {4, h(3), false},
	} {
		t.Run(name, func(t *testing.T) {
			rc := newReceiver(t, "none")
			rc.always = func(w http.ResponseWriter, _ *http.Request) bool {
				rc.reply(w, 200, map[string]any{"stream": stream, "accepted": 0, "skipped": 0, "head": map[string]any{"count": tc.count, "hash": tc.hash},
					"attested_count": math.MinInt64, "stopped": map[string]any{"index": 0, "seq": 0, "code": "chain-broken", "message": "x", "retryable": true}})
				return true
			}
			s := newSender(t, c, rc, func(cfg *syncsend.Config) { cfg.MaxRecords = 10 })
			_, done := drain(t, s)
			st := s.Status()
			if done != tc.stop || (tc.stop && st.StoppedCode != syncsend.CodeBadAnswer) || st.Attested < 0 {
				t.Fatalf("done %v: %+v", done, st)
			}
		})
	}
}

// A retry-after that would overflow a duration is capped; a negative one is none.
func TestHugeRetryAfterIsCapped(t *testing.T) {
	c := newChain(t, false)
	c.add(3, 0)
	for _, v := range []string{"9223372036854775807", "-5", "99999999999999999999"} {
		rc := newReceiver(t, "none")
		rc.getStatus, rc.getRetryAfter = http.StatusServiceUnavailable, v
		s := newSender(t, c, rc, nil)
		d, done := drain(t, s)
		if done || d <= 0 || d > 2*time.Hour {
			t.Fatalf("%s: delay %v", v, d)
		}
	}
}
