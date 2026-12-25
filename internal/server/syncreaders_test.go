package server_test

// SC-12: a caller listed only in a stream's readers may read that stream and may never write it.

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
)

const readerA = "site-a/reader"

// readerReg is a PUT body for the sender's stream; readers is left out when nil.
func readerReg(s *sender, readers any, principals ...string) map[string]any {
	body := map[string]any{"origin": s.origin, "vkeys": []string{s.vkey}, "principals": principals, "binding": "checkpoint"}
	if readers != nil {
		body["readers"] = readers
	}
	return body
}

func (l *syncLab) put(id string, body any) syncAnswer {
	return l.call("PUT", "/v1/sync/streams/"+id, adminTok, body)
}

func TestSyncStreamReaderNeverWrites(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		a := newSender(t, "log-a").grow(100, "a")
		l.put("a", readerReg(a, []string{readerA}, writerA)).is(t, 201, "")
		l.push("a", a.batch("a", 0, 10, 100)).is(t, 200, "")
		row, records := l.stream("a"), len(l.records())

		batchBody := a.batch("a", 10, 20, 100)
		cpBody := map[string]any{"stream": "a", "note": a.checkpoint(20)}
		regBody := readerReg(a, []string{readerA}, writerA, writerB)
		entries := map[string]any{"provider": provName, "entries": batch(1, "x")}
		for _, w := range []struct {
			method, path string
			body         any
		}{
			{"POST", "/v1/sync/records", batchBody},
			{"POST", "/v1/sync/checkpoints", cpBody},
			{"PUT", "/v1/sync/streams/a", regBody},
			{"PUT", "/v1/sync/streams/new", regBody},
			{"POST", server.SyncEntriesPath, entries},
		} {
			if r := l.call(w.method, w.path, readerA, w.body); r.status != 403 {
				t.Errorf("%s %s as a reader: %d %s", w.method, w.path, r.status, r.raw)
			}
		}
		if !reflect.DeepEqual(l.stream("a"), row) {
			t.Fatalf("the stream row changed: %+v", l.stream("a"))
		}
		if n := len(l.records()); n != records {
			t.Fatalf("the chain changed: %d records, had %d", n, records)
		}
		// The same bodies are good ones: they succeed from a principal, a registered appender and an admin.
		l.call("POST", "/v1/sync/records", writerA, batchBody).is(t, 200, "")
		l.call("POST", "/v1/sync/checkpoints", writerA, cpBody).is(t, 200, "")
		l.call("POST", server.SyncEntriesPath, appender, entries).is(t, 200, "")
		l.call("PUT", "/v1/sync/streams/a", adminTok, regBody).is(t, 200, "")
		l.call("PUT", "/v1/sync/streams/new", adminTok, regBody).is(t, 201, "")
		l.chainOK()
	})
}

func TestSyncStreamReaderReadsOneStreamOnly(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		a := newSender(t, "log-a").grow(20, "a")
		b := newSender(t, "log-b").grow(20, "b")
		l.put("a", readerReg(a, []string{readerA}, writerA)).is(t, 201, "")
		l.put("b", readerReg(b, nil, writerB)).is(t, 201, "")
		l.call("GET", "/v1/sync/streams/b", readerA, nil).is(t, 403, "")
		l.call("GET", "/v1/sync/streams/nope", readerA, nil).is(t, 403, "")
		l.call("POST", "/v1/sync/records", readerA, b.batch("b", 0, 10, 20)).is(t, 403, "")
		l.call("POST", "/v1/sync/checkpoints", readerA, map[string]any{"stream": "b", "note": b.checkpoint(0)}).is(t, 403, "")
		l.call("PUT", "/v1/sync/streams/b", readerA, readerReg(b, []string{readerA}, writerB)).is(t, 403, "")
		// A reader is answered as a principal is.
		as := func(tok string) string {
			return string(l.call("GET", "/v1/sync/streams/a", tok, nil).is(t, 200, "").raw)
		}
		if as(readerA) != as(writerA) {
			t.Fatalf("reader %s, principal %s", as(readerA), as(writerA))
		}
		// A caller in both lists writes, by principals.
		l.put("a", readerReg(a, []string{writerA}, writerA)).is(t, 200, "")
		l.push("a", a.batch("a", 0, 10, 20)).is(t, 200, "")
		l.chainOK()
	})
}

// syncMembers are the sync objects of the sync.stream.register records, oldest first.
func (l *syncLab) syncMembers() []map[string]any {
	var out []map[string]any
	for _, r := range l.records() {
		if r["tool"] == server.ToolSyncStreamRegister {
			out = append(out, r["sync"].(map[string]any))
		}
	}
	return out
}

func readersIn(t *testing.T, m map[string]any) string {
	t.Helper()
	v, has := m["readers"]
	if !has {
		return "absent"
	}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestSyncStreamReaderUpdatesAreRecorded(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		a := newSender(t, "log-a").grow(10, "a")
		today := []string{"anchor_count", "anchor_frontier", "anchor_hash", "binding", "created", "origin", "principals", "stream", "vkeys"}
		check := func(body map[string]any, status int, records int, last string, reads int) {
			t.Helper()
			l.put("a", body).is(t, status, "")
			got := l.syncMembers()
			if len(got) != records {
				t.Fatalf("%d registration records, want %d (%v)", len(got), records, got)
			}
			if r := readersIn(t, got[len(got)-1]); r != last {
				t.Fatalf("the record names readers %s, want %s", r, last)
			}
			if r := l.call("GET", "/v1/sync/streams/a", readerA, nil); r.status != reads {
				t.Fatalf("the reader got %d, want %d", r.status, reads)
			}
		}
		check(readerReg(a, nil, writerA), 201, 1, "absent", 403)
		if keys := slices.Sorted(maps.Keys(l.syncMembers()[0])); !slices.Equal(keys, today) {
			t.Fatalf("a stream with no readers is recorded with %v", keys)
		}
		check(readerReg(a, []string{}, writerA), 200, 1, "absent", 403) // [] and absent are the same registration
		check(readerReg(a, []string{readerA}, writerA), 200, 2, `["site-a/reader"]`, 200)
		check(readerReg(a, []string{readerA}, writerA), 200, 2, `["site-a/reader"]`, 200)
		check(readerReg(a, []string{"site-a/*"}, writerA), 200, 3, `["site-a/*"]`, 200)
		check(readerReg(a, []string{readerA}, writerA), 200, 4, `["site-a/reader"]`, 200)
		check(readerReg(a, nil, writerA), 200, 5, "[]", 403) // a PUT without the field clears the list
		check(readerReg(a, []string{}, writerA), 200, 5, "[]", 403)
		check(readerReg(a, []string{readerA}, writerA), 200, 6, `["site-a/reader"]`, 200)
		check(readerReg(a, []string{}, writerA), 200, 7, "[]", 403)
		check(readerReg(a, nil, writerA, writerB), 200, 8, "absent", 403) // none before or after
		l.chainOK()
	})
}

func TestSyncStreamReadersBadInput(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		a := newSender(t, "log-a").grow(10, "a")
		l.put("a", readerReg(a, []string{readerA}, writerA)).is(t, 201, "")
		row, records := l.stream("a"), len(l.records())
		many := make([]string, 33)
		for i := range many {
			many[i] = fmt.Sprintf("site-a/reader-%d", i)
		}
		for name, v := range map[string]any{
			"33 globs": many, "an empty glob": []string{""}, "257 characters": []string{strings.Repeat("x", 257)},
			"257 characters of two bytes": []string{strings.Repeat("é", 257)},
			"a line break":                []string{"a\nb"}, "a string": readerA, "null": json.RawMessage("null"),
			"a number in the list": []any{1}, "null in the list": []any{nil},
		} {
			body := readerReg(a, v, writerA)
			for _, id := range []string{"a", "new"} {
				if r := l.put(id, body); r.status != 400 {
					t.Errorf("%s on %s: %d %s", name, id, r.status, r.raw)
				}
			}
		}
		if !reflect.DeepEqual(l.stream("a"), row) || len(l.records()) != records {
			t.Fatal("a refused registration stored something")
		}
		if _, err := l.rd().SyncStream(t.Context(), "new"); err != store.ErrNotFound {
			t.Fatalf("new: %v", err)
		}
		// The limit is in characters, as the published schema's maxLength is.
		l.put("new", readerReg(a, append(many[:31:31], strings.Repeat("é", 256)), writerA)).is(t, 201, "")
	})
}
