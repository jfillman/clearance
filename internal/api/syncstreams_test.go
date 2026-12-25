package api

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// seedStream registers stream "site-a" (principals ns/svc) and gives it n records, the first att of them attested.
func seedStream(n int, att int64) func(tx store.Tx) error {
	return func(tx store.Tx) error {
		sw := tx.(store.SyncWriter)
		if err := sw.RegisterSyncStream(bg, store.SyncStream{ID: "site-a", Origin: "site-a-log", Principals: []string{"ns/svc", "user:sam"},
			Binding: store.SyncBindingNone, AnchorHash: syncverify.Genesis, AnchorFrontier: []string{}}); err != nil {
			return err
		}
		w := evidence.Writer{Provider: evidence.Provider{Name: "sender", Version: "1.0.0"}, Verified: evidence.ProviderVerified}
		head := evidence.Start
		acc, _ := syncverify.NewAccumulator(syncverify.Frontier{})
		var recs []store.SyncRecord
		for i := 0; i < n; i++ {
			rec, _, err := evidence.Seal(head, map[string]any{"ts": "2026-11-29T10:00:00Z", "tool": "session.open", "session": fmt.Sprint(i)}, w)
			if err != nil {
				return err
			}
			raw, _ := canon.Canonical(rec)
			recs = append(recs, store.SyncRecord{Seq: int64(i), Hash: rec["hash"].(string), Tool: "session.open", Raw: raw})
			head = evidence.Checkpoint{Count: head.Count + 1, Head: rec["hash"].(string)}
			_ = acc.Add(rec["hash"].(string))
		}
		fr := make([]string, 0)
		for _, h := range acc.Frontier().Hashes {
			fr = append(fr, fmt.Sprintf("%x", h))
		}
		return sw.AppendSyncBatch(bg, store.SyncBatch{Stream: "site-a", WasHash: syncverify.Genesis, Records: recs, HeadCount: int64(n), HeadHash: head.Head, Frontier: fr, AttestedCount: att})
	}
}

// Both reads of a mirrored stream check the caller against the stream's registered principals before a row is read.
func TestSyncStreamReadsCheckTheCallerAgainstTheStreamsPrincipals(t *testing.T) {
	each(t, world{syncSeed: seedStream(7, 3)}, func(t *testing.T, h *harness) {
		h.srv.opt.Access.Admins = []string{"user:alice"}
		// A registered principal reads the state and the records, with each record's assurance beside it.
		st := h.ok("/v1/sync/streams/site-a", "svc")
		if hd := st["head"].(map[string]any); hd["count"] != json.Number("7") || st["attested_count"] != json.Number("3") || st["checkpoint"] != nil || st["binding"] != "none" {
			t.Fatalf("%v", st)
		}
		page := h.ok("/v1/sync/streams/site-a/records?from=2&limit=4", "svc")
		its := items(page)
		if len(its) != 4 || its[0]["seq"] != json.Number("2") || its[0]["assurance"] != "attested" || its[1]["assurance"] != "received" || its[3]["seq"] != json.Number("5") {
			t.Fatalf("%v", page)
		}
		if page["next"] != json.Number("5") {
			t.Fatalf("next %v", page["next"])
		}
		if all := h.ok("/v1/sync/streams/site-a/records", "svc"); len(items(all)) != 7 || all["next"] != nil {
			t.Fatalf("%v", all)
		}
		// A registered person who also holds a machine role (a notifier) reads it as a registered principal.
		h.srv.opt.Access.Notifiers = append(h.srv.opt.Access.Notifiers, "user:sam")
		h.ok("/v1/sync/streams/site-a", "sam")
		h.ok("/v1/sync/streams/site-a/records", "sam")
		// An admin reads it too; an unknown stream is 404 for an admin and 403 for everyone else.
		h.ok("/v1/sync/streams/site-a", "alice")
		h.ok("/v1/sync/streams/site-a/records", "alice")
		for _, p := range []string{"/v1/sync/streams/site-a", "/v1/sync/streams/site-a/records"} {
			for _, tok := range []string{"tower", "sync", "bob", "audit", "carol"} { // not registered for the stream: workloads, a person, an auditor
				if r := h.get(p, tok); r.status != 403 {
					t.Errorf("GET %s as %s: %d %s", p, tok, r.status, r.body)
				}
			}
			if r := h.get(p, ""); r.status != 401 {
				t.Errorf("no token: %d", r.status)
			}
			if r := h.get(p, "svc"); r.status != 200 {
				t.Errorf("GET %s as the principal: %d", p, r.status)
			}
		}
		for _, p := range []string{"/v1/sync/streams/nope", "/v1/sync/streams/nope/records"} {
			if r := h.get(p, "svc"); r.status != 403 {
				t.Errorf("an unknown stream for a non-admin: %s %d", p, r.status)
			}
			if r := h.get(p, "alice"); r.status != 404 {
				t.Errorf("an unknown stream for an admin: %s %d", p, r.status)
			}
		}
		// A delegate acting for a registered person is not that person, and a bad query is refused.
		h.status(t, 403, "GET", "/v1/sync/streams/site-a", "tower", "user:alice")
		h.status(t, 400, "GET", "/v1/sync/streams/site-a/records?from=x", "svc", "")
		h.status(t, 400, "GET", "/v1/sync/streams/site-a/records?bogus=1", "svc", "")
	})
}

// A caller listed only in a stream's readers is answered as a principal is, on that stream and nowhere else, and only as
// itself (SC-12).
func TestSyncStreamReadersReadOneStreamAsThemselves(t *testing.T) {
	seed := seedStream(7, 3)
	each(t, world{syncSeed: func(tx store.Tx) error {
		if err := seed(tx); err != nil {
			return err
		}
		sw := tx.(store.SyncWriter)
		if err := sw.ReplaceSyncRegistration(bg, "site-a", nil, []string{"ns/svc"}, []string{"user:carol", "hangar-prod/clearance-system/*"}); err != nil {
			return err
		}
		return sw.RegisterSyncStream(bg, store.SyncStream{ID: "site-b", Origin: "site-b-log", Principals: []string{"ns/other"},
			Binding: store.SyncBindingNone, AnchorHash: syncverify.Genesis, AnchorFrontier: []string{}})
	}}, func(t *testing.T, h *harness) {
		for _, p := range []string{"/v1/sync/streams/site-b", "/v1/sync/streams/site-b/records", "/v1/sync/streams/nope", "/v1/sync/streams/nope/records"} {
			for _, tok := range []string{"sync", "carol"} {
				if r := h.get(p, tok); r.status != 403 {
					t.Errorf("GET %s as a reader of another stream (%s): %d %s", p, tok, r.status, r.body)
				}
			}
		}
		h.status(t, 403, "GET", "/v1/evidence", "sync", "")
		// A delegate acting for a listed person is not that person.
		h.status(t, 403, "GET", "/v1/sync/streams/site-a", "tower", "user:carol")
		h.status(t, 403, "GET", "/v1/sync/streams/site-a/records", "tower", "user:carol")
		for _, p := range []string{"/v1/sync/streams/site-a", "/v1/sync/streams/site-a/records?from=2&limit=4"} {
			want := h.get(p, "svc")
			for _, tok := range []string{"sync", "carol"} { // a workload and a person
				if r := h.get(p, tok); r.status != 200 || string(r.body) != string(want.body) {
					t.Errorf("GET %s as the reader %s: %d %s, the principal gets %s", p, tok, r.status, r.body, want.body)
				}
			}
		}
	})
}

// A record read through the records route, with the assurance the route adds taken off again, has the bytes it was sealed
// with (syncverify.RecordBytes), whatever this route's encoder escapes. The chain holds what an encoder could change: <, >,
// &, U+2028, a non-ASCII letter, an integer no float64 holds, and records of schema v0-draft before the v1 ones.
// A second field beside the record would fail here: programs that copy a stream take off only the assurance.
func TestAStreamRecordReadBackHasItsSealedBytes(t *testing.T) {
	file, err := os.ReadFile("../evidence/testdata/go-extended.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.TrimSuffix(string(file), "\n")
	for _, s := range []string{"<", ">", "&", "\u2028", "é", "123456789012345678901234567890", evidence.SchemaV0, `"schema":"clearance.evidence/v1"`} {
		if !strings.Contains(text, s) {
			t.Fatalf("the chain has no %q", s)
		}
	}
	lines := strings.Split(text, "\n")
	var recs []map[string]any
	var stored []store.SyncRecord
	var hashes []string
	for i, line := range lines {
		rec, f := syncverify.ParseRecord(i, []byte(line), syncverify.Limits{})
		if f != nil {
			t.Fatal(f)
		}
		recs = append(recs, rec)
		hashes = append(hashes, rec["hash"].(string))
		stored = append(stored, store.SyncRecord{Seq: int64(i), Hash: hashes[i], Tool: fmt.Sprint(rec["tool"]), Raw: []byte(line)})
	}
	// A receiver takes this chain.
	if _, f := syncverify.VerifyBatch(syncverify.Start(), syncverify.Batch{PrevHash: syncverify.Genesis, Records: recs}, nil, syncverify.Limits{}); f != nil {
		t.Fatal(f)
	}
	fr, err := syncverify.FrontierOf(hashes)
	if err != nil {
		t.Fatal(err)
	}
	frontier := []string{}
	for _, h := range fr.Hashes {
		frontier = append(frontier, fmt.Sprintf("%x", h))
	}
	seed := func(tx store.Tx) error {
		sw := tx.(store.SyncWriter)
		if err := sw.RegisterSyncStream(bg, store.SyncStream{ID: "site-a", Origin: "site-a-log", Principals: []string{"ns/svc"},
			Binding: store.SyncBindingNone, AnchorHash: syncverify.Genesis, AnchorFrontier: []string{}}); err != nil {
			return err
		}
		return sw.AppendSyncBatch(bg, store.SyncBatch{Stream: "site-a", WasHash: syncverify.Genesis, Records: stored,
			HeadCount: int64(len(lines)), HeadHash: hashes[len(hashes)-1], Frontier: frontier, AttestedCount: 3})
	}
	each(t, world{syncSeed: seed}, func(t *testing.T, h *harness) {
		r := h.get("/v1/sync/streams/site-a/records", "svc")
		var page struct {
			Items []json.RawMessage `json:"items"`
		}
		if err := json.Unmarshal(r.body, &page); r.status != 200 || err != nil || len(page.Items) != len(lines) {
			t.Fatalf("%d, %d records, %v", r.status, len(page.Items), err)
		}
		for i, raw := range page.Items {
			rec, f := syncverify.ParseRecord(i, raw, syncverify.Limits{})
			if f != nil {
				t.Fatal(f)
			}
			if _, err := syncverify.RecordBytes(rec); err == nil {
				t.Errorf("record %d: accepted with the route's assurance", i)
			}
			delete(rec, "assurance")
			if got, err := syncverify.RecordBytes(rec); err != nil || string(got) != lines[i] {
				t.Errorf("record %d: %v\n got %s\nwant %s", i, err, got, lines[i])
			}
		}
	})
}
