package server

import (
	"encoding/json"
	"testing"

	"github.com/jfillman/clearance/pkg/syncverify"
)

// FuzzSyncBatch feeds the entries route's batch decoder and entry checks arbitrary bodies: never a panic; a batch that
// decodes holds 1 to the limit entries; the accepted entries are a prefix of the request, every one passes the entry check
// again, no two share a key; and a failure is at the index right after the prefix.
func FuzzSyncBatch(f *testing.F) {
	entry := `{"key":"site-1/1","kind":"audit.event","ts":"2026-11-29T10:00:00Z","record":{"action":"key.rotated",` +
		`"actor":{"type":"workload","id":"sender"},"result":"ok","detail":{"reason":"scheduled"}}}`
	f.Add([]byte(`{"provider":"control-plane","entries":[` + entry + `]}`))
	f.Add([]byte(`{"provider":"control-plane","entries":[` + entry + `,` + entry + `]}`))
	f.Add([]byte(`{"provider":"control-plane","entries":[` + entry + `,null,` + entry + `]}`))
	f.Add([]byte(`{"provider":"control-plane","entries":[{"key":"k","kind":"decision","ts":"x","record":{}}]}`))
	f.Add([]byte(`{"provider":"control-plane","entries":[{"key":"k","kind":"audit.event","ts":"2026-11-29T10:00:00Z","extra":1,"record":{}}]}`))
	f.Add([]byte(`{"provider":"control-plane","entries":[],"x":1}`))
	f.Add([]byte(`{"provider":"control-plane","entries":[` + entry + `]} trailing`))
	f.Add([]byte(`{"provider":1,"entries":{}}`))
	f.Add([]byte("\xff\x00{"))
	f.Fuzz(func(t *testing.T, body []byte) {
		const max = 5
		req, bad := decodeBatch(body, max)
		if bad != "" {
			return
		}
		if n := len(req.Entries); n < 1 || n > max || req.Provider == "" {
			t.Fatalf("a decoded batch has %d entries and provider %q", n, req.Provider)
		}
		lim := syncverify.Limits{}.Defaulted()
		valid, stop := checkEntries(req.Entries, lim)
		if stop != nil && stop.Index != len(valid) {
			t.Fatalf("the failure is at %d, after a prefix of %d", stop.Index, len(valid))
		}
		if stop == nil && len(valid) != len(req.Entries) {
			t.Fatalf("no failure and %d of %d entries", len(valid), len(req.Entries))
		}
		seen := map[string]bool{}
		for i, e := range valid {
			if f := syncverify.CheckEntry(i, e, lim); f != nil {
				t.Fatalf("an accepted entry fails the check again: %v", f)
			}
			if seen[e.Key] {
				t.Fatalf("key %q twice", e.Key)
			}
			seen[e.Key] = true
			// The entry is what the chain will hold: it re-encodes.
			if _, err := json.Marshal(auditEvent("p", e, "2026-11-30T12:00:00Z")); err != nil {
				t.Fatalf("the event does not encode: %v", err)
			}
		}
	})
}
