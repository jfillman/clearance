package server_test

// SC-24: a registrar (CLEARANCE_SYNC_REGISTRARS) registers streams and gets no other route by it.

import (
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"clearancehq.dev/clearance/internal/server"
	"clearancehq.dev/clearance/internal/syncrecv"
)

const (
	registrar       = "ops/provisioner"
	registrarPerson = "user:registrar"
)

func newRegistrarLab(t *testing.T, dsn string) *syncLab {
	return newStreamLab(t, dsn, &syncrecv.Config{MaxRecords: 100, Registrars: []string{registrar, registrarPerson}})
}

func TestARegistrarRegistersAStreamAndRotatesItsKeys(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newRegistrarLab(t, dsn)
		a, next := newSender(t, "log-a").grow(20, "a"), newSender(t, "log-a")
		put := func(token string, body any) syncAnswer { return l.call("PUT", "/v1/sync/streams/a", token, body) }
		body := readerReg(a, []string{readerA}, writerA)
		if r := put("ops/other", body); r.status != 403 || !strings.Contains(string(r.raw), "ops/other may not register streams") {
			t.Fatalf("a caller on neither list: %d %s", r.status, r.raw)
		}
		put(registrar, body).is(t, 201, "")
		l.push("a", a.batch("a", 0, 10, 20)).is(t, 200, "")
		rotated := readerReg(a, []string{readerA}, writerA)
		rotated["vkeys"] = []string{a.vkey, next.vkey}
		put(registrar, rotated).is(t, 200, "")
		put(adminTok, body).is(t, 200, "") // an admin still may
		var by []string
		for _, r := range l.records() {
			if r["tool"] == server.ToolSyncStreamRegister {
				by = append(by, r["principal"].(string))
			}
		}
		if want := []string{registrar, registrar, adminTok}; !slices.Equal(by, want) {
			t.Fatalf("the records name %v, want %v", by, want)
		}
		// Neither the state nor the write of a stream comes with the list.
		for _, tok := range []string{registrar, registrarPerson} {
			if r := l.call("GET", "/v1/sync/streams/a", tok, nil); r.status != 403 {
				t.Errorf("the state as %s: %d %s", tok, r.status, r.raw)
			}
			if r := l.call("POST", server.SyncRecordsPath, tok, a.batch("a", 10, 20, 20)); r.status != 403 {
				t.Errorf("a write as %s: %d %s", tok, r.status, r.raw)
			}
		}
		l.chainOK()
	})
}

// Every route answers a registrar as it answers a caller on no list, except PUT of a stream. The table marks no route as an
// admin's, so the test compares answers instead: a new route is covered when it is in the table. An admin's answers are the
// control: some must differ, or the requests stop before the admin check and the comparison says nothing.
func TestARegistrarGetsNoOtherRoute(t *testing.T) {
	l := newRegistrarLab(t, "")
	a := newSender(t, "log-a").grow(20, "a")
	l.put("a", readerReg(a, nil, writerA)).is(t, 201, "")

	type req struct{ method, path string }
	// Mounted beside the table (server.New); TestTheRoutesBesideTheTable fails when another is.
	reqs := []req{{"POST", server.SyncEntriesPath}, {"POST", server.SyncRecordsPath}, {"POST", server.SyncCheckpointsPath},
		{"GET", "/v1/sync/streams/a"}}
	segment := regexp.MustCompile(`\{[^}]+\}`)
	for _, rt := range server.Routes() {
		if !rt.LongPoll {
			reqs = append(reqs, req{rt.Method, segment.ReplaceAllString(rt.Path, "1")})
		}
	}
	bodies := map[string]any{
		"/v1/breakglass":       map[string]any{"reason": "a drill for the test", "ttl": "5m", "cluster": "c1", "env": "prod"},
		server.SyncRecordsPath: a.batch("a", 0, 10, 20),
	}
	ask := func(q req, token string) int {
		var body any
		if q.method != http.MethodGet {
			if body = bodies[q.path]; body == nil {
				body = map[string]any{}
			}
		}
		return l.call(q.method, q.path, token, body).status
	}
	var admins []string
	for _, q := range reqs {
		for nobody, reg := range map[string]string{"ops/nobody": registrar, "user:nobody": registrarPerson} {
			if n, r := ask(q, nobody), ask(q, reg); n != r {
				t.Errorf("%s %s: %d for a registrar (%s), %d for a caller on no list", q.method, q.path, r, reg, n)
			}
		}
		if ask(q, "user:nobody") != ask(q, adminTok) {
			admins = append(admins, q.method+" "+q.path)
		}
	}
	t.Logf("answers that differ for an admin: %v", admins)
	// Not in the comparison: GET of applied changes and of the protection, which look for a provider before they look for an
	// admin, and the deny of a change, which needs one that is held (below).
	for _, want := range []string{"POST /v1/breakglass", "POST /v1/ledger/keys/rotate", "POST /v1/keys/1/revoke", "POST /v1/packets",
		"POST /v1/statements", "GET /v1/breakglass", "GET /v1/sync/streams/a"} {
		if !slices.Contains(admins, want) {
			t.Errorf("%s answers an admin as it answers anybody: the comparison is empty there", want)
		}
	}

	id := l.do("POST", "/v1/clearances", ci, registration(headSHA)).want(t, 200, "").body["id"].(string)
	for _, c := range []struct {
		token  string
		status int
	}{{"user:nobody", 403}, {registrarPerson, 403}, {adminTok, 200}} {
		if r := l.call("POST", "/v1/clearances/"+id+"/deny", c.token, map[string]any{"reason": "a drill for the test"}); r.status != c.status {
			t.Errorf("deny as %s: %d %s", c.token, r.status, r.raw)
		}
	}
}

// server.New mounts the table, the receiver's five routes and the test-only record reader. Another route beside the table
// must be added to TestARegistrarGetsNoOtherRoute, and to this list.
func TestTheRoutesBesideTheTable(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range regexp.MustCompile(`s\.mux\.Handle(?:Func)?\((.+?), `).FindAllStringSubmatch(string(src), -1) {
		got = append(got, m[1])
	}
	want := []string{`rt.Pattern()`, `"POST "+SyncEntriesPath`, `"POST "+SyncRecordsPath`, `"POST "+SyncCheckpointsPath`,
		`"PUT "+SyncStreamPattern`, `"GET "+SyncStreamPattern`, `"GET "+DevRecordsPath`}
	if !slices.Equal(got, want) {
		t.Errorf("server.go mounts %q\nwant %q", got, want)
	}
}
