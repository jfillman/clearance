package api

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/store"
)

// The record-reader role (beta): a machine that reads every evidence record on GET /v1/stream?types=records and nothing
// else.

const exporter = "exporters/one"

func withRecordReaders(o *Options) {
	o.Access.RecordReaders = []string{"exporters/*"}
}

func routePath(path string) string {
	return strings.NewReplacer("{id}", "c-1", "{seq}", "1", "{cluster}", "hangar-prod").Replace(path)
}

// Every route of the table but the stream refuses a record reader. A route that asks no token answers it as it answers
// anyone. A mirrored-stream route admits any authenticated caller to its handler, which holds the stream's own registry:
// a record reader that is not registered there is refused.
func TestARecordReaderIsRefusedEveryOtherRoute(t *testing.T) {
	w := world{events: fixtureEvents(), changes: fixtureChanges(), syncSeed: seedStream(7, 3)}
	each(t, w, func(t *testing.T, h *harness) {
		refused, open := 0, 0
		for _, rt := range Routes() {
			p := routePath(rt.Path)
			if rt.Path == streamPath {
				continue
			}
			if in(rt.Roles, RoleAny) {
				open++
				with, without := h.get(p, "exporter"), h.get(p, "")
				if with.status != without.status || with.status == 401 || with.status == 403 {
					t.Errorf("%s asks no token: %d with the reader's, %d without", p, with.status, without.status)
				}
				continue
			}
			refused++
			if rt.Path == "/v1/sync/streams/{id}" || rt.Path == "/v1/sync/streams/{id}/records" {
				h.status(t, 403, "GET", strings.Replace(rt.Path, "{id}", "site-a", 1), "exporter", "")
				h.status(t, 403, "GET", strings.Replace(rt.Path, "{id}", "nope", 1), "exporter", "")
				continue
			}
			h.status(t, 403, "GET", p, "exporter", "")
		}
		if refused == 0 || open == 0 || refused+open+1 != len(Routes()) {
			t.Fatalf("walked %d refused and %d open routes of %d", refused, open, len(Routes()))
		}
		// naming a person needs the delegate role, which it does not hold
		h.status(t, 403, "GET", "/v1/stream?types=records", "exporter", "user:alice")
	}, withRecordReaders)
}

// The stream admits a record reader with types=records and nothing else. A repeated parameter is the 400 every route
// answers.
func TestARecordReaderAsksForRecordsOnly(t *testing.T) {
	each(t, world{events: fixtureEvents()}, func(t *testing.T, h *harness) {
		for _, q := range []string{"", "?types=", "?types=%20", "?types=clearances", "?types=records,clearances",
			"?types=clearances,records", "?types=records,records", "?types=records,", "?types=Records", "?types=sessions",
			"?after=-1"} {
			h.status(t, 403, "GET", "/v1/stream"+q, "exporter", "")
		}
		for _, q := range []string{"?types=records&types=clearances", "?types=records&types=records"} {
			h.status(t, 400, "GET", "/v1/stream"+q, "exporter", "")
		}
		srv := httptest.NewServer(h.srv.Handler())
		t.Cleanup(srv.Close)
		// white space around the one value is the same value
		if res, _ := openStream(t, srv.URL+"/v1/stream?types=%20records%20", "exporter", ""); res.StatusCode != 200 {
			t.Errorf("types with white space: %d", res.StatusCode)
		}
	}, withRecordReaders)
}

func TestARecordReaderHoldsNoRoleWithoutTheSetting(t *testing.T) {
	each(t, world{events: fixtureEvents()}, func(t *testing.T, h *harness) {
		h.status(t, 403, "GET", "/v1/stream?types=records", "exporter", "")
	})
}

// The role is for machines, and a principal that holds another machine role too keeps the first one its route admits.
func TestRecordReaderAndTheOtherRoles(t *testing.T) {
	p := principals["exporter"]
	ids := []string{p.ID}
	for _, c := range []struct {
		name   string
		access Access
		routes []string
		want   string
	}{
		{"alone, on the stream", Access{}, StreamRoles, RoleRecordReader},
		{"alone, on a person's route", Access{}, PersonRoles, RoleRecordReader},
		{"alone, on a mirrored stream", Access{}, SyncRoles, RoleSync},
		{"an auditor", Access{Auditors: ids}, StreamRoles, RoleAuditor},
		{"a notifier, on the stream", Access{Notifiers: ids}, StreamRoles, RoleNotifier},
		{"a feed reader, on the stream", Access{FeedReaders: []FeedReader{{p.ID, "*"}}}, StreamRoles, RoleFeed},
		{"an observer, on the stream", Access{ObservationReaders: ids}, StreamRoles, RoleRecordReader},
		{"an observer, on an observation read", Access{ObservationReaders: ids}, ObservationRoles, RoleObserver},
		{"a session reader, on the stream", Access{SessionReaders: ids}, StreamRoles, RoleRecordReader},
		{"a session reader, on the evidence", Access{SessionReaders: ids}, EvidenceRoles, RoleSessionReader},
	} {
		a := c.access
		a.RecordReaders = ids
		v, err := a.ViewerFor(bg, p, "", c.routes)
		if err != nil || v.Role != c.want {
			t.Errorf("%s: %+v %v, want %s", c.name, v, err, c.want)
			continue
		}
		if v.Role == RoleRecordReader && (v.All() || v.AllChanges()) {
			t.Errorf("%s: a record reader sees all", c.name)
		}
		if held := a.HeldRoles(p); !in(held, RoleRecordReader) {
			t.Errorf("%s: held roles %v", c.name, held)
		}
	}
	for _, roles := range [][]string{NotifierChangeRoles, NotifierCountRoles, FeedRoles, PersonRoles, EvidenceRoles,
		ObservationRoles, SyncRoles, AnyCaller} {
		if in(roles, RoleRecordReader) {
			t.Errorf("record-reader is in %v", roles)
		}
	}

	person := authn.Principal{ID: "exporters/person", Kind: authn.KindPerson}
	a := &Access{RecordReaders: []string{"exporters/*"}}
	v, err := a.ViewerFor(bg, person, "", StreamRoles)
	if err != nil || v.Role != RolePerson || v.AllStreamRecords() {
		t.Errorf("a person whose id matches: %+v %v", v, err)
	}
	if held := a.HeldRoles(person); !reflect.DeepEqual(held, []string{RolePerson}) {
		t.Errorf("a person's held roles %v", held)
	}
}

// A notifier listed as a record reader too is a notifier on the stream: records stay refused.
func TestANotifierListedAsARecordReaderIsStillRefusedRecords(t *testing.T) {
	each(t, world{events: fixtureEvents()}, func(t *testing.T, h *harness) {
		h.status(t, 403, "GET", "/v1/stream?types=records", "tower", "")
	}, func(o *Options) { o.Access.RecordReaders = []string{tower} })
}

func TestARecordReaderReadsEveryRecordAsStored(t *testing.T) {
	c := change("c-9", "gate-api", "cleared", "group:default/team-gate", 1, "2026-10-30T12:40:00Z", nil)
	events := append(fixtureEvents(), deployEvent("deploy.clear", c, "hangar-prod", "cleared"))
	each(t, world{events: events, changes: []store.Change{onCluster(c, "hangar-prod")}}, func(t *testing.T, h *harness) {
		add, _ := appenders.Load(h.srv.opt.Store)
		srv := httptest.NewServer(h.srv.Handler())
		t.Cleanup(srv.Close)
		res, ch := openStream(t, srv.URL+"/v1/stream?types=records&after=-1", "exporter", "")
		if res.StatusCode != 200 {
			t.Fatal(res.StatusCode)
		}
		same := func(e sse, seq int) {
			t.Helper()
			id := strconv.Itoa(seq)
			if e.event != "record" || e.id != id {
				t.Fatalf("%d: %+v", seq, e)
			}
			got := resp{200, []byte(e.data)}.json(t)
			want := h.ok("/v1/evidence/"+id, "audit")
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%d: the stream sent %s, the record is %v", seq, e.data, want)
			}
		}
		for seq := range events {
			same(next(t, ch), seq)
		}
		// A later deploy record arrives as a record alone: no clearance event after it.
		add.(appender)(t, []store.Event{deployEvent("deploy.clear", c, "hangar-prod", "cleared"),
			ev(map[string]any{"principal": "ci/verifier", "tool": "provenance.verify"})}, nil)
		same(next(t, ch), len(events))
		same(next(t, ch), len(events)+1)
	}, withRecordReaders, func(o *Options) { o.StreamPoll = 20 * time.Millisecond })
}

// firstBlock is the lines a stream sends before its first blank line.
func firstBlock(t *testing.T, url, token, lastID string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(bg, 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	if lastID != "" {
		req.Header.Set("Last-Event-ID", lastID)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal(url, res.StatusCode)
	}
	var lines []string
	sc := bufio.NewScanner(res.Body)
	for sc.Scan() {
		if sc.Text() == "" {
			return lines
		}
		lines = append(lines, sc.Text())
	}
	t.Fatal("no first block: ", sc.Err())
	return nil
}

func TestTheRecordStreamTellsANewClientTheHead(t *testing.T) {
	events := fixtureEvents()
	head := "id: " + strconv.Itoa(len(events)-1)
	plain := []string{"retry: 3000", ": clearance stream"}
	each(t, world{events: events}, func(t *testing.T, h *harness) {
		srv := httptest.NewServer(h.srv.Handler())
		t.Cleanup(srv.Close)
		for _, c := range []struct {
			query, token, lastID string
			head                 bool
		}{
			{"?types=records", "audit", "", true},
			{"?types=records", "exporter", "", true},
			{"?types=records", "audit", "3", false},
			{"?types=records", "exporter", "3", false},
			{"?types=records&after=3", "audit", "", false},
			{"?types=records&after=3", "exporter", "", false},
			{"?types=records", "alice", "", false},
			{"?types=records,clearances", "audit", "", false},
			{"?types=clearances", "audit", "", false},
			{"", "audit", "", false},
		} {
			want := plain
			if c.head {
				want = append([]string{head}, plain...)
			}
			if got := firstBlock(t, srv.URL+"/v1/stream"+c.query, c.token, c.lastID); !reflect.DeepEqual(got, want) {
				t.Errorf("%s as %s after %q: %q, want %q", c.query, c.token, c.lastID, got, want)
			}
		}
	}, withRecordReaders)
}

func TestTheHeadOfAnEmptyChain(t *testing.T) {
	each(t, world{}, func(t *testing.T, h *harness) {
		srv := httptest.NewServer(h.srv.Handler())
		t.Cleanup(srv.Close)
		for _, token := range []string{"audit", "exporter"} {
			if got := firstBlock(t, srv.URL+"/v1/stream?types=records", token, ""); len(got) == 0 || got[0] != "id: -1" {
				t.Errorf("%s: %q", token, got)
			}
		}
		// and it is a cursor the stream takes back
		if res, _ := openStream(t, srv.URL+"/v1/stream?types=records", "exporter", "-1"); res.StatusCode != 200 {
			t.Error(res.StatusCode)
		}
	}, withRecordReaders)
}

// A record written after the head was read, before the poller has looked again, is above the cursor and is sent. The
// long poll keeps the write ahead of the first look.
func TestARecordWrittenBeforeTheFirstPollIsDelivered(t *testing.T) {
	events := fixtureEvents()
	each(t, world{events: events}, func(t *testing.T, h *harness) {
		add, _ := appenders.Load(h.srv.opt.Store)
		srv := httptest.NewServer(h.srv.Handler())
		t.Cleanup(srv.Close)
		_, ch := openStream(t, srv.URL+"/v1/stream?types=records", "exporter", "")
		waitFor(t, "the preamble", func() bool { return streamsOpen(ch) })
		add.(appender)(t, []store.Event{ev(map[string]any{"principal": "ci/verifier", "tool": "provenance.verify"})}, nil)
		if e := next(t, ch); e.event != "record" || e.id != strconv.Itoa(len(events)) {
			t.Fatalf("%+v", e)
		}
	}, withRecordReaders, func(o *Options) { o.StreamPoll = 500 * time.Millisecond })
}

func TestRecordReadersRefusedAtStartUp(t *testing.T) {
	load := func(v string) (Config, error) {
		m := map[string]string{"CLEARANCE_API_DSN": "postgres://x", "CLEARANCE_WORKLOAD_AUTH": "tokenreview",
			"CLEARANCE_API_RECORD_READERS": v}
		return FromEnv(func(k string) string { return m[k] })
	}
	for _, bad := range []string{"*", "?", "**", "?*", "*,exporters/one", "[a-z]*", "[]a-zA-Z0-9]*", "[!]a]*", " * ", "exporters/one,?*"} {
		if _, err := load(bad); err == nil || !strings.Contains(err.Error(), "CLEARANCE_API_RECORD_READERS") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, good := range []string{"", exporter, "exporters/*", "*/exporter", "ns/reader-?"} {
		cfg, err := load(good)
		if err != nil {
			t.Errorf("%q: %v", good, err)
		} else if good != "" && !reflect.DeepEqual(cfg.RecordReaders, []string{good}) {
			t.Errorf("%q: %v", good, cfg.RecordReaders)
		}
	}
}
