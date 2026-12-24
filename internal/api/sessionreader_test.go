package api

import (
	"strconv"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/store"
)

// GW-6, GW-9: a session reader sees its own records of the tasks its own verified caller opened, children included, and
// nothing else; the evidence reads only. A task is the pair (caller, task_id).
func sessionReaderEvents() []store.Event {
	call := func(who string) map[string]any { return map[string]any{"provider": "gateway", "principal": who} }
	open := func(task, session, caller string) store.Event {
		return ev(map[string]any{"task_id": task, "session": session, "principal": "user:alice", "agent": "coding-agent",
			"tool": "session.open", "result": "opened", "caller": call(caller)})
	}
	use := func(task, session, caller string) store.Event {
		return ev(map[string]any{"task_id": task, "session": session, "principal": "user:alice", "agent": "coding-agent",
			"tool": "repo.pr.open", "tier": 1, "caller": call(caller)})
	}
	return []store.Event{
		open("t-a", "s-a", "gateways/one"),      // 0
		use("t-a", "s-a", "gateways/one"),       // 1
		open("t-b", "s-b", "gateways/two"),      // 2: the same person, another gateway
		use("t-b", "s-b", "gateways/two"),       // 3
		use("t-a", "s-a-child", "gateways/one"), // 4: a spawned child under t-a
		// 5: a refused open: no task_id, so no owner
		ev(map[string]any{"principal": "user:alice", "agent": "coding-agent", "tool": "session.open", "decision": "deny",
			"rule": "R001", "result": "denied", "caller": call("gateways/one")}),
		// 6: a call with no live session
		ev(map[string]any{"session": "s-gone", "principal": "user:alice", "tool": "repo.pr.open", "decision": "deny",
			"rule": "R002", "result": "denied", "caller": call("gateways/one")}),
		// 7: a record written without a caller (an older one) is never owned by anyone
		ev(map[string]any{"task_id": "t-old", "session": "s-old", "principal": "user:alice", "tool": "session.open"}),
		// 8: another gateway opens the id t-a too: its own task, so only it sees this record
		open("t-a", "s-a-2", "gateways/two"),
	}
}

// GW-9: two gateways use one task id, in either order of opening. Each reads all of its own records and none of the
// other's: opening an id first gives no claim on another caller's records.
func TestTwoCallersWithOneTaskIDHaveTwoTasks(t *testing.T) {
	rec := func(tool, session, caller string) store.Event {
		return ev(map[string]any{"task_id": "t-x", "session": session, "principal": "user:alice", "agent": "coding-agent",
			"tool": tool, "caller": map[string]any{"provider": "gateway", "principal": caller}})
	}
	// Each gateway: its open (seq), a call, and a call of a spawned child.
	own := func(who, s string) []store.Event {
		return []store.Event{rec("session.open", s, who), rec("repo.pr.open", s, who), rec("repo.pr.open", s+"-child", who)}
	}
	for _, c := range []struct{ name, first, second string }{
		{"one opens first", "gateways/one", "gateways/two"},
		{"two opens first", "gateways/two", "gateways/one"},
	} {
		t.Run(c.name, func(t *testing.T) {
			events := append(own(c.first, "s-first"), own(c.second, "s-second")...)
			seqsOf := map[string][]int64{c.first: {2, 1, 0}, c.second: {5, 4, 3}}
			each(t, world{events: events}, func(t *testing.T, h *harness) {
				for who, other := range map[string]string{"gw1": "gw2", "gw2": "gw1"} {
					id := principals[who].ID
					eqSeqs(t, who, seqs(mustJSON200(t, h, "/v1/evidence", who, "")), seqsOf[id]...)
					eqSeqs(t, who+" by task", seqs(mustJSON200(t, h, "/v1/evidence?task=t-x", who, "")), seqsOf[id]...)
					if n := h.ok("/v1/evidence/counts?by=tool&task=t-x", who); num(n["total"]) != 3 {
						t.Errorf("%s: counts of its task: %v", who, n)
					}
					for _, seq := range seqsOf[principals[other].ID] {
						h.status(t, 404, "GET", "/v1/evidence/"+strconv.FormatInt(seq, 10), who, "")
					}
				}
			}, withSessionReaders("gateways/*"))
		})
	}
}

func withSessionReaders(globs ...string) option {
	return func(o *Options) { o.Access.SessionReaders = globs }
}

func TestSessionReaderSeesOnlyTheTasksItOpened(t *testing.T) {
	each(t, world{events: sessionReaderEvents()}, func(t *testing.T, h *harness) {
		eqSeqs(t, "gateway one", seqs(mustJSON200(t, h, "/v1/evidence", "gw1", "")), 4, 1, 0)
		eqSeqs(t, "gateway two", seqs(mustJSON200(t, h, "/v1/evidence", "gw2", "")), 8, 3, 2)
		eqSeqs(t, "gateway one, one session", seqs(mustJSON200(t, h, "/v1/evidence?session=s-a-child", "gw1", "")), 4)
		eqSeqs(t, "gateway one asks for another's task", seqs(mustJSON200(t, h, "/v1/evidence?task=t-b", "gw1", "")))
		eqSeqs(t, "the person is the same, the gateway is not", seqs(mustJSON200(t, h, "/v1/evidence?principal=user:alice", "gw2", "")), 8, 3, 2)
		for _, p := range []string{"/v1/evidence/1", "/v1/evidence/4"} {
			h.status(t, 200, "GET", p, "gw1", "")
		}
		for _, p := range []string{"/v1/evidence/2", "/v1/evidence/3", "/v1/evidence/5", "/v1/evidence/6", "/v1/evidence/7", "/v1/evidence/8"} {
			h.status(t, 404, "GET", p, "gw1", "")
		}
		if c := h.ok("/v1/evidence/counts?by=tool", "gw1"); num(c["total"]) != 3 {
			t.Errorf("gateway one's counts: %v", c)
		}
		if c := h.ok("/v1/evidence/counts?by=tool", "gw2"); num(c["total"]) != 3 {
			t.Errorf("gateway two's counts: %v", c)
		}
		// no widening through the counts: an observed scope is read whole by the other readers, and cost is a cost read
		h.status(t, 403, "GET", "/v1/evidence/counts?by=cost", "gw1", "")
		h.status(t, 403, "GET", "/v1/evidence/counts?by=tool&scope=acct", "gw1", "")
	}, withSessionReaders("gateways/*"))
}

func TestSessionReaderIsRefusedEveryOtherRoute(t *testing.T) {
	each(t, world{events: sessionReaderEvents(), changes: fixtureChanges()}, func(t *testing.T, h *harness) {
		for _, p := range []string{"/v1/evidence/verify", "/v1/clearances", "/v1/clearances/counts?by=state", "/v1/policy",
			"/v1/receipts?repo=jfillman/flight-api", "/v1/exceptions", "/v1/coverage", "/v1/observations?scope=acct",
			"/v1/whoami", "/v1/stream", "/v1/attestations", "/v1/definitions"} {
			h.status(t, 403, "GET", p, "gw1", "")
		}
		// naming a person needs the delegate role, which it does not hold
		h.status(t, 403, "GET", "/v1/evidence", "gw1", "user:alice")
	}, withSessionReaders("gateways/*"))
}

func TestWithoutTheRoleAGatewayReadsNothing(t *testing.T) {
	each(t, world{events: sessionReaderEvents()}, func(t *testing.T, h *harness) {
		h.status(t, 403, "GET", "/v1/evidence", "gw1", "")
	})
}

// A principal that is an auditor too keeps the auditor's read; the role is for machines only.
func TestSessionReaderAndAuditorOrder(t *testing.T) {
	gw := principals["gw1"]
	a := &Access{Auditors: []string{gw.ID}, SessionReaders: []string{gw.ID}}
	v, err := a.ViewerFor(bg, gw, "", EvidenceRoles)
	if err != nil || v.Role != RoleAuditor || !v.All() {
		t.Fatalf("an auditor and a session reader: %+v %v", v, err)
	}
	a = &Access{SessionReaders: []string{gw.ID}}
	if v, err = a.ViewerFor(bg, gw, "", EvidenceRoles); err != nil || !v.SessionReader() || v.Person != gw.ID {
		t.Fatalf("a session reader: %+v %v", v, err)
	}
	if v, _ = a.ViewerFor(bg, gw, "", PersonRoles); v.Role != RoleSessionReader || allowed(v.Role, PersonRoles) {
		t.Fatalf("a person route does not admit it: %+v", v)
	}
	person := authn.Principal{ID: "gateways/person", Kind: authn.KindPerson}
	a = &Access{SessionReaders: []string{"gateways/*"}}
	if v, _ := a.ViewerFor(bg, person, "", EvidenceRoles); v.Role != RolePerson {
		t.Fatalf("a person is never a session reader: %+v", v)
	}
	if got := a.HeldRoles(gw); len(got) != 1 || got[0] != RoleSessionReader {
		t.Fatalf("held roles %v", got)
	}
}

func TestSessionReadersRefusedAtStartUp(t *testing.T) {
	base := map[string]string{"CLEARANCE_API_DSN": "postgres://x", "CLEARANCE_WORKLOAD_AUTH": "tokenreview"}
	ok := func(v string) error {
		m := map[string]string{"CLEARANCE_API_SESSION_READERS": v}
		for k, x := range base {
			m[k] = x
		}
		_, err := FromEnv(func(k string) string { return m[k] })
		return err
	}
	for _, bad := range []string{"*", "?", "**", "*,gateways/one", "[a-z]*", "[]a-zA-Z0-9]*", "[!]a]*", " * ", "gateways/one,?*"} {
		if err := ok(bad); err == nil || !strings.Contains(err.Error(), "CLEARANCE_API_SESSION_READERS") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, good := range []string{"", "gateways/one", "gateways/*", "*/gateway", "ns/gw-?"} {
		if err := ok(good); err != nil && strings.Contains(err.Error(), "SESSION_READERS") {
			t.Errorf("%q: %v", good, err)
		}
	}
}
