package server_test

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/hcprun"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
)

// CF-49: every record a route writes to the core's own chain is measured once, in the group of who caused it. The check
// sits in the fixture, so each request of every test in this package goes through it; requireSizedRoutes then says that
// the whole run reached every route that writes.

// noSignInRoutes are the routes whose records nobody signed in for.
var noSignInRoutes = map[string]bool{"GET /v1/packets/{id}": true, "GET /v1/packets/{id}/sample": true, "POST /v1/packets/{id}/receipts": true}

// notSizedHere are the routes that are not a GET and that this package sees write nothing, with the reason.
var notSizedHere = map[string]string{
	"POST /v1/clearance-policy/explain": "it answers a question",
	"POST /v1/definitions/review":       "it answers a question",
	"PUT /v1/grant-reports/{cluster}":   "the report is kept in memory",
	"POST /v1/ledger/keys/rotate":       "it needs a ledger: internal/core tests it",
	"POST /v1/github/webhook":           "its worker writes after the request: internal/githubapp tests it",
	"POST " + hcprun.Path:               "its worker writes after the request: internal/hcprun tests it",
}

// sizedRoutes are the routes that must be seen to write a record. They come from the server's own table, so a new route that is
// not a GET fails the run until a test makes it write, or until it is in notSizedHere.
func sizedRoutes() map[string]bool {
	out := map[string]bool{"GET /v1/packets/{id}": true, "GET /v1/packets/{id}/sample": true,
		// the sync routes are not in Routes
		"POST " + server.SyncEntriesPath: true, "POST " + server.SyncRecordsPath: true, "POST " + server.SyncCheckpointsPath: true, "PUT " + server.SyncStreamPattern: true}
	for _, rt := range server.Routes() {
		if at := rt.Method + " " + rt.Path; rt.Method != http.MethodGet && notSizedHere[at] == "" {
			out[at] = true
		}
	}
	return out
}

var sized = struct {
	sync.Mutex
	seen map[string]bool
}{seen: map[string]bool{}}

var routeRx = func() map[string]*regexp.Regexp {
	out := map[string]*regexp.Regexp{}
	for _, rt := range server.Routes() {
		path := regexp.MustCompile(`\\\{[^}]*\\\}`).ReplaceAllString(regexp.QuoteMeta(rt.Path), `[^/]+`)
		out[rt.Method+" "+rt.Path] = regexp.MustCompile("^" + rt.Method + " " + path + "$")
	}
	return out
}()

func routeOf(r *http.Request) string {
	at := r.Method + " " + r.URL.Path
	if strings.HasPrefix(r.URL.Path, "/v1/sync/streams/") { // the sync routes are not in Routes
		return r.Method + " " + server.SyncStreamPattern
	}
	for name, rx := range routeRx {
		if rx.MatchString(at) {
			return name
		}
	}
	return at
}

// sizedCounts is how many records were measured, by group.
func sizedCounts(t testing.TB, c *core.Core) map[string]int64 {
	wc, ok := c.Store.(store.WrittenCounter)
	if !ok {
		return nil
	}
	var b strings.Builder
	if err := wc.Written().WriteMetrics(&b); err != nil {
		t.Error(err)
	}
	out := map[string]int64{}
	for sc := bufio.NewScanner(strings.NewReader(b.String())); sc.Scan(); {
		if rest, ok := strings.CutPrefix(sc.Text(), `clearance_record_size_bytes_count{sender="`); ok {
			group, value, _ := strings.Cut(rest, `"} `)
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				t.Errorf("%s: %v", sc.Text(), err)
			}
			out[group] = n
		}
	}
	return out
}

// sizedHandler checks each request that no other overlaps.
func sizedHandler(t testing.TB, c *core.Core, next http.Handler) http.Handler {
	var mu sync.Mutex
	active, overlapped := 0, false
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		active++
		overlapped = active > 1 || overlapped
		before := sizedCounts(t, c)
		mu.Unlock()
		next.ServeHTTP(w, r)
		mu.Lock()
		defer mu.Unlock()
		alone, after := !overlapped, sizedCounts(t, c)
		if active--; active == 0 {
			overlapped = false
		}
		if !alone {
			return
		}
		route, want, other := routeOf(r), store.SenderCaller, store.SenderNoSignIn
		if noSignInRoutes[route] {
			want, other = other, want
		}
		if after[other] != before[other] {
			t.Errorf("%s: %d records measured as %s", route, after[other]-before[other], other)
		}
		if after[want] > before[want] {
			sized.Lock()
			sized.seen[route] = true
			sized.Unlock()
		}
	})
}

// sizedOnce checks that the records measured are the records of the chain.
func sizedOnce(t testing.TB, c *core.Core) {
	recs, err := c.Store.Records(context.Background(), 0, 1<<20)
	if err != nil {
		return // the test closed the store
	}
	var n int64
	for _, v := range sizedCounts(t, c) {
		n += v
	}
	if n != int64(len(recs)) {
		t.Errorf("%d records measured, the chain holds %d", n, len(recs))
	}
}

// requireSizedRoutes fails a whole run (no -run, no -skip, no -short) in which a route of sizedRoutes wrote nothing, or a route that is
// not listed wrote something.
func requireSizedRoutes(code int) int {
	for _, name := range []string{"test.run", "test.skip", "test.list", "test.short"} {
		if f := flag.Lookup(name); f != nil && f.Value.String() != "" && f.Value.String() != "false" {
			return code
		}
	}
	if code != 0 {
		return code
	}
	listed := sizedRoutes()
	var wrong []string
	for r := range listed {
		if !sized.seen[r] {
			wrong = append(wrong, "no test saw "+r+" write a measured record")
		}
	}
	for r := range sized.seen {
		if !listed[r] {
			wrong = append(wrong, r+" writes a record and is not expected to (sizedRoutes, notSizedHere)")
		}
	}
	sort.Strings(wrong)
	for _, w := range wrong {
		fmt.Fprintln(os.Stderr, "evidence sizes:", w)
		code = 1
	}
	return code
}

// A record over the size is stored as any other, with one line that names the sender and holds no value from the record.
func TestALargeRecordIsStoredWithOneWarning(t *testing.T) {
	cfg := config(t, "")
	cfg.EvidenceWarn = store.SizeWatch{RecordBytes: 100}
	at := time.Now() // one hour of the clock for both records: a new hour would allow a second line
	f, log := loggedFixtureAt(t, cfg, func() time.Time { return at })
	for range 2 {
		f.evaluate(prOpenAllowed, func(m map[string]any) {
			ctx := m["context"].(map[string]any)
			ctx["session_id"], ctx["session"].(map[string]any)["id"] = "a-value-of-the-record", "a-value-of-the-record"
		})
	}
	if recs := f.records(); len(recs) != 2 || recs[1]["session"] != "a-value-of-the-record" {
		t.Fatalf("the records: %v", recs)
	}
	var lines []string
	for _, l := range strings.Split(log.String(), "\n") {
		if strings.Contains(l, "evidence size:") {
			lines = append(lines, l)
		}
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "sender="+gw) || !strings.Contains(lines[0], "kind=tool.call") || strings.Contains(lines[0], "a-value-of-the-record") {
		t.Errorf("the lines: %q", lines)
	}
}
