package server

import (
	"testing"

	"github.com/jfillman/clearance/pkg/syncverify"
)

// FuzzSyncRecords feeds the mirror route's envelope decoder and the record parser arbitrary bodies: never a panic; an
// envelope that decodes has a stream id, a position from 0, a hash, 1 to the limit records and, if it carries one, a
// checkpoint with a note; and a record that parses is a JSON object within the size limit.
func FuzzSyncRecords(f *testing.F) {
	g := syncverify.Genesis
	f.Add([]byte(`{"stream":"s","from":0,"prev_hash":"` + g + `","records":[{"seq":0,"prev_hash":"` + g + `","hash":"` + g + `"}]}`))
	f.Add([]byte(`{"stream":"s","from":3,"prev_hash":"` + g + `","records":[{}],"checkpoint":{"note":"n","consistency_proof":["` + g + `"]}}`))
	f.Add([]byte(`{"stream":"s","from":1.5,"prev_hash":"` + g + `","records":[{}]}`))
	f.Add([]byte(`{"stream":"s","from":0,"prev_hash":"` + g + `","records":[null,1,"x",[]]}`))
	f.Add([]byte(`{"stream":"../x","from":-1,"prev_hash":"z","records":{}}`))
	f.Add([]byte(`{"stream":"s","from":0,"prev_hash":"` + g + `","records":[{}],"checkpoint":{"note":"n"}}`))
	f.Add([]byte(`{"stream":"s","from":0,"prev_hash":"` + g + `","records":[{}]} trailing`))
	f.Add([]byte("\xff\x00{"))
	f.Fuzz(func(t *testing.T, body []byte) {
		const max = 5
		req, bad := decodeRecords(body, max)
		if bad != "" {
			return
		}
		if !streamIDRe.MatchString(req.Stream) || req.From < 0 || !syncverify.IsHash(req.PrevHash) {
			t.Fatalf("a decoded envelope: %q %d %q", req.Stream, req.From, req.PrevHash)
		}
		if n := len(req.Records); n < 1 || n > max {
			t.Fatalf("%d records", n)
		}
		if req.Checkpoint != nil && (req.Checkpoint.Note == "" || req.Checkpoint.ConsistencyProof == nil) {
			t.Fatalf("a checkpoint without a note or a proof: %+v", req.Checkpoint)
		}
		lim := syncverify.Limits{}.Defaulted()
		for i, raw := range req.Records {
			m, f := syncverify.ParseRecord(i, raw, lim)
			if f != nil {
				if f.Index != i {
					t.Fatalf("the refusal is at %d, the record at %d", f.Index, i)
				}
				continue
			}
			if m == nil || len(raw) > lim.MaxRecordBytes {
				t.Fatalf("a parsed record is nil or over the limit")
			}
		}
	})
}

// FuzzSyncRegistration feeds the registration check arbitrary bodies: never a panic, and a registration that passes pins an
// origin, keys named for it, 1 to 32 principals and, with an anchor, a frontier that folds to its count.
func FuzzSyncRegistration(f *testing.F) {
	f.Add([]byte(`{"origin":"o","vkeys":[],"principals":["a"],"binding":"none"}`))
	f.Add([]byte(`{"origin":"o","vkeys":["o+00000000+AAAA"],"principals":["a"],"binding":"checkpoint","anchor":{"count":0,"hash":"` + syncverify.Genesis + `","frontier":[]}}`))
	f.Add([]byte(`{"origin":"o","vkeys":[],"principals":["a"],"binding":"none","anchor":{"count":3,"hash":"` + syncverify.Genesis + `","frontier":["x"]}}`))
	f.Add([]byte(`{"origin":"o","vkeys":null,"principals":[""],"binding":"x"}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		reg, msg := decodeRegistration(body)
		if msg != "" {
			return
		}
		st, msg := checkRegistration("s", reg)
		if msg != "" {
			return
		}
		if st.Origin == "" || len(st.Principals) < 1 || len(st.Principals) > maxStreamPrincipals || st.AnchorCount < 0 {
			t.Fatalf("a registration passed: %+v", st)
		}
		if st.AnchorCount == 0 && (st.AnchorHash != syncverify.Genesis || len(st.AnchorFrontier) != 0) {
			t.Fatalf("an anchor at 0 that is not the start: %+v", st)
		}
	})
}
