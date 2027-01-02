package server_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/jfillman/clearance/internal/api"
	"github.com/jfillman/clearance/internal/attest"
	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/personcli"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg"
)

// Which reports about a change count (reportscope.go). In protectionFixture agent-prod has an entry for hangar-prod, agent-dev one
// for hangar-dev, agent-both one for hangar-x and hangar-prod, and argo-gate none.

var (
	scopeTree  = canon.SHA256Hex([]byte("tree 1"))
	scopeOther = canon.SHA256Hex([]byte("tree 2"))
	inProd     = map[string]any{"cluster": "hangar-prod", "environment": "prod"}
	inDev      = map[string]any{"cluster": "hangar-dev", "environment": "dev"}
)

func scopeReport(provider, kind, id string, dest map[string]any, more map[string]any) map[string]any {
	rec := map[string]any{"principal": "x", "target": "t", "result": "r", "app": "gate-api", "destination": dest}
	if id != "" {
		rec["change"] = map[string]any{"id": id}
	}
	for k, v := range more {
		rec[k] = v
	}
	return map[string]any{"provider": provider, "kind": kind, "record": rec}
}

func scopeException(provider, id string, dest map[string]any) map[string]any {
	return scopeReport(provider, "deploy.exception", id, dest, map[string]any{"exception": map[string]any{"kind": "out-of-band",
		"objects": []any{map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "namespace": "n", "name": "gate-api"}}}})
}

func scopeOutcome(provider, id, tree string, applied bool, dest map[string]any) map[string]any {
	ch := map[string]any{"tree": "sha256:" + tree}
	if id != "" {
		ch["id"] = id
	}
	return scopeReport(provider, "deploy.outcome", "", dest, map[string]any{"change": ch,
		"outcome": map[string]any{"applied": applied, "digests": map[string]any{"sha256": tree}}})
}

func scopeDegraded(provider, id string, dest map[string]any) map[string]any {
	now := time.Now().UTC()
	return scopeReport(provider, "deploy.degraded", id, dest, map[string]any{"decision": "allow", "coverage": "coverage-unavailable",
		"outage": map[string]any{"from": now.Add(-time.Hour).Format(time.RFC3339), "to": now.Format(time.RFC3339)}})
}

// scopeChange registers hangar-prod's change; cleared clears it, and running also reports its apply by hangar-prod's own agent.
func scopeChange(t *testing.T, f *fixture, cleared, running bool) string {
	t.Helper()
	reg := registration(headSHA)
	reg["treeDigest"] = scopeTree
	id := f.do("POST", "/v1/clearances", ci, reg).want(t, 200, "").body["id"].(string)
	if cleared {
		f.do("POST", "/v1/clearances/"+id+"/clear", "user:erin", nil).want(t, 200, "")
	}
	if running {
		f.do("POST", "/v1/records", agentProd, scopeOutcome("agent-prod", id, scopeTree, true, inProd)).want(t, 200, "")
	}
	return id
}

// scopeState is everything a report could move: the change's record, its token's life and the row of its target.
func scopeState(t *testing.T, f *fixture, id string) string {
	t.Helper()
	ctx := context.Background()
	c, err := f.core.Store.Change(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	s := string(c.Record)
	if tk, err := f.core.Store.Token(ctx, id); err == nil {
		s += " token live " + map[bool]string{true: "yes", false: "no"}[tk.RevokedAt == nil]
	}
	if l, err := f.core.Store.LastApplied(ctx, "hangar-prod", "prod", "gate-api"); err == nil {
		s += " runs " + l.ChangeID
		if l.InTime != nil {
			s += map[bool]string{true: " in time", false: " ended"}[*l.InTime]
		}
	}
	return s
}

func lastScopeRecord(f *fixture) store.Record { r := f.records(); return r[len(r)-1] }

func scopeMetrics(t *testing.T, f *fixture) string {
	t.Helper()
	var b bytes.Buffer
	if err := f.core.Server.WriteMetrics(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// A report from a sender that may not speak for the change's cluster, or that names another destination than the change's, is
// recorded with the reason and changes nothing.
func TestAReportOutsideItsClusterChangesNothing(t *testing.T) {
	workspace := map[string]any{"workspace": map[string]any{"backend": "s3", "key": "prod/network.tfstate", "name": "default"}}
	for _, c := range []struct {
		name             string
		cleared, running bool
		who              string
		body             func(id string) map[string]any
		reason           string // the metric's
	}{
		{"an exception, the sender's own destination", true, true, agentDev, func(id string) map[string]any { return scopeException("agent-dev", id, inDev) }, "destination"},
		{"an exception, the change's destination", true, true, agentDev, func(id string) map[string]any { return scopeException("agent-dev", id, inProd) }, "cluster"},
		{"an exception about a workspace", true, true, noBinding, func(id string) map[string]any { return scopeException("argo-gate", id, workspace) }, "destination"},
		{"an exception by a provider without entries", true, true, noBinding, func(id string) map[string]any { return scopeException("argo-gate", id, inProd) }, "cluster"},
		{"an exception of the cluster's own agent for another environment", true, true, agentProd, func(id string) map[string]any {
			return scopeException("agent-prod", id, map[string]any{"cluster": "hangar-prod", "environment": "staging"})
		}, "destination"},
		{"an apply that did not happen", true, false, agentDev, func(id string) map[string]any { return scopeOutcome("agent-dev", id, scopeTree, true, inProd) }, "cluster"},
		{"a failure that did not happen", true, true, agentDev, func(id string) map[string]any { return scopeOutcome("agent-dev", id, scopeTree, false, inProd) }, "cluster"},
		{"another tree and no change id", true, true, agentDev, func(string) map[string]any { return scopeOutcome("agent-dev", "", scopeOther, true, inProd) }, "cluster"},
		{"an outcome, the sender's own destination", true, true, agentDev, func(id string) map[string]any { return scopeOutcome("agent-dev", id, scopeTree, false, inDev) }, "destination"},
		{"degraded, the sender's own destination", false, false, agentDev, func(id string) map[string]any { return scopeDegraded("agent-dev", id, inDev) }, "destination"},
		{"degraded, the change's destination", false, false, agentDev, func(id string) map[string]any { return scopeDegraded("agent-dev", id, inProd) }, "cluster"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := protectionFixture(t, "")
			id := scopeChange(t, f, c.cleared, c.running)
			before, n := scopeState(t, f, id), len(f.records())
			body := c.body(id)
			body["record"].(map[string]any)["source"] = map[string]any{"name": "s", "event_id": "e-1"}
			f.do("POST", "/v1/records", c.who, body).want(t, 200, "")
			if after := scopeState(t, f, id); after != before {
				t.Errorf("the report changed the change, its token or its target:\n%s\n%s", before, after)
			}
			last := lastScopeRecord(f)
			if len(f.records()) != n+1 || last["tool"] != body["kind"] {
				t.Fatalf("%d new records, the last is %v", len(f.records())-n, last["tool"])
			}
			if u, _ := last["unattached"].(string); !strings.Contains(u, "recorded") {
				t.Errorf("the record does not say why it changed nothing: %v", last["unattached"])
			}
			if want := map[string]evidence.Standing{"cluster": evidence.ReportNotCounted, "destination": evidence.ReportNotItsChange}[c.reason]; evidence.StandingOf(last) != want {
				t.Errorf("a reader of the chain takes it as %d, want %d: %v", evidence.StandingOf(last), want, last["unattached"])
			}
			if c.reason == "cluster" && (last["breakglass"] != nil || last["outage_policy"] != nil) {
				t.Errorf("the core added a window or a policy to a report that does not count: %v %v", last["breakglass"], last["outage_policy"])
			}
			if m := scopeMetrics(t, f); !strings.Contains(m, `reason="`+c.reason+`"} 1`) {
				t.Errorf("not counted for %s:\n%s", c.reason, m)
			}
			// The same event again: the first answer, no second record.
			if a := f.do("POST", "/v1/records", c.who, body).want(t, 200, ""); a.body["duplicate"] != true || len(f.records()) != n+1 {
				t.Errorf("sent again: %v, %d records", a.body, len(f.records()))
			}
			// The change is not stuck: a waiting one can still be cleared.
			if !c.cleared {
				f.do("POST", "/v1/clearances/"+id+"/clear", "user:erin", nil).want(t, 200, "")
			}
		})
	}
}

// The senders that may speak for the cluster are acted on as before: its own agent, and one agent of several clusters.
func TestAReportOfItsOwnClusterCounts(t *testing.T) {
	for who, provider := range map[string]string{agentProd: "agent-prod", agentOdd: "agent-both"} {
		f := protectionFixture(t, "")
		id := scopeChange(t, f, true, false)
		f.do("POST", "/v1/records", who, scopeOutcome(provider, id, scopeTree, true, inProd)).want(t, 200, "")
		if u := lastScopeRecord(f)["unattached"]; u != nil || !strings.Contains(scopeState(t, f, id), "runs "+id+" in time") {
			t.Errorf("%s: its outcome did not count: %v", provider, u)
		}
		f.do("POST", "/v1/records", who, scopeException(provider, id, inProd)).want(t, 200, "")
		if s := scopeState(t, f, id); !strings.Contains(s, "token live no") {
			t.Errorf("%s: its exception did not count: %s", provider, s)
		}
		if strings.Contains(scopeMetrics(t, f), "clearance_reports_not_acted_on_total{") {
			t.Errorf("%s: counted as not acted on", provider)
		}
	}
}

// A provider without entries still counts on a cluster that no entries name, so an installation that has none keeps working.
func TestAProviderWithoutEntriesCountsWhereNobodyHasAny(t *testing.T) {
	f := protectionFixture(t, "")
	reg := registration(headSHA)
	reg["treeDigest"], reg["cluster"] = scopeTree, "hangar-y"
	id := f.do("POST", "/v1/clearances", ci, reg).want(t, 200, "").body["id"].(string)
	c := f.do("GET", "/v1/clearances/"+id, ci, nil).want(t, 200, "")
	f.do("POST", "/v1/records", noBinding, scopeException("argo-gate", id, map[string]any{"cluster": "hangar-y", "environment": "prod"})).want(t, 200, "")
	if after := f.do("GET", "/v1/clearances/"+id, ci, nil).want(t, 200, ""); after.body["state"] != "exception" {
		t.Errorf("%v, was %v", after.body["state"], c.body["state"])
	}
}

// Another cluster's agent can put its report beside an open window; the core does not tie the two.
func TestAReportOutsideItsClusterIsInNoWindow(t *testing.T) {
	f := protectionFixture(t, "")
	f.core.Gate.Config.Admins = []string{"user:admin"}
	id := f.do("POST", "/v1/breakglass", "user:admin", map[string]any{"reason": "prod is down", "ttl": "45m", "cluster": "hangar-prod", "env": "prod"}).
		want(t, 200, "").body["id"].(string)
	f.do("POST", "/v1/records", agentDev, scopeException("agent-dev", "", inProd)).want(t, 200, "")
	last := lastScopeRecord(f)
	if last["breakglass"] != nil || slices.Contains(last["verified"].([]any), any("breakglass")) {
		t.Errorf("tied to the window %v, verified %v", last["breakglass"], last["verified"])
	}
	f.do("POST", "/v1/records", agentProd, scopeException("agent-prod", "", inProd)).want(t, 200, "")
	if last := lastScopeRecord(f); last["breakglass"] != id {
		t.Errorf("the cluster's own report is not tied to the window: %v", last["breakglass"])
	}
	own, _ := gate.SeqInt(lastScopeRecord(f)["seq"])
	// The record that closes the window lists the cluster's own report and not the other.
	f.do("POST", "/v1/breakglass/"+id+"/close", "user:admin", nil).want(t, 200, "")
	closed := lastScopeRecord(f)
	b1, _ := json.Marshal(closed["changes"])
	if closed["tool"] != "breakglass.close" || strings.Count(string(b1), `"seq"`) != 1 || !strings.Contains(string(b1), fmt.Sprintf(`"seq":%d`, own)) {
		t.Errorf("the closing record %v lists %s, want only seq %d", closed["tool"], b1, own)
	}
}

// 200 is what an agent takes as the core's consent, so an exemption for another cluster is refused. The attempt is recorded once with
// its reason, and counted. One that says it ended or was refused asks for nothing, and is recorded as any other report.
func TestAnExemptionForAnotherClusterIsRefusedAndRecorded(t *testing.T) {
	in := time.Now().Add(24 * time.Hour)
	ask := func(env, state string, expires time.Time) map[string]any {
		b := exemption(env, state, expires, nil)
		b["provider"] = "agent-dev"
		b["record"].(map[string]any)["source"] = map[string]any{"name": "argocd-agent", "event_id": "gx-" + env + "-" + state}
		return b
	}
	for name, c := range map[string]map[string]any{
		"requested": ask("staging", "requested", in),
		"active":    ask("staging", "active", in),
		"expiring":  ask("staging", "expiring", in),
		// These two are 409 for the cluster's own agent, and not recorded.
		"a protected environment": ask("prod", "requested", in),
		"too long":                ask("staging", "requested", time.Now().Add(200*24*time.Hour)),
	} {
		t.Run(name, func(t *testing.T) {
			f := protectionFixture(t, "")
			n := len(f.records())
			for range 3 { // the agent asks again: refused again, and no second record
				a := f.do("POST", "/v1/records", agentDev, c).want(t, 403, "")
				if msg, _ := a.body["error"].(string); !strings.Contains(msg, "exemption is not granted") || !strings.Contains(msg, "may not report for this cluster") {
					t.Fatalf("the answer does not say why: %v", a.body)
				}
				if len(f.records()) != n+1 {
					t.Fatalf("%d records, want 1", len(f.records())-n)
				}
			}
			last := lastScopeRecord(f)
			if u, _ := last["unattached"].(string); !strings.HasPrefix(u, gate.NotTheSendersCluster) || last["breakglass"] != nil {
				t.Errorf("recorded with %v, window %v", last["unattached"], last["breakglass"])
			}
			if m := scopeMetrics(t, f); !strings.Contains(m, `reason="cluster"} 1`) {
				t.Errorf("not counted:\n%s", m)
			}
		})
	}
	f := protectionFixture(t, "")
	for _, state := range []string{"expired", "refused"} {
		f.do("POST", "/v1/records", agentDev, ask("staging", state, in)).want(t, 200, "")
		if lastScopeRecord(f)["unattached"] == nil {
			t.Errorf("%s: recorded as if the cluster had it", state)
		}
	}
	n := len(f.records())
	bad := ask("staging", "requested", in)
	delete(bad["record"].(map[string]any)["exception"].(map[string]any)["exemption"].(map[string]any), "reason")
	f.do("POST", "/v1/records", agentDev, bad).want(t, 400, "")
	if len(f.records()) != n {
		t.Error("a malformed exemption is recorded")
	}
	// The cluster's own agent is granted it as before.
	f.do("POST", "/v1/records", agentProd, exemption("staging", "requested", in, nil)).want(t, 200, "")
}

// Two clusters' agents under one provider share the space of event ids. A report about the other cluster with an id that the real report
// has, before it or after it, neither takes the real one's place nor is taken for it.
func TestAReportOutsideItsClusterDoesNotTakeAnEventID(t *testing.T) {
	const a, b = "clearance-system/clearance-argocd-agent", "prod-b/clearance-system/clearance-argocd-agent"
	for _, on := range []string{"memory", "postgres"} {
		for _, outsideFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, outside first %v", on, outsideFirst), func(t *testing.T) {
				dsn := ""
				if on == "postgres" {
					dsn = pgDSN(t)
				}
				f := noteFixtureOn(t, noteProviders(t, "several-clusters"), dsn)
				reg := registration(headSHA)
				reg["treeDigest"], reg["cluster"] = scopeTree, "prod-a"
				id := f.do("POST", "/v1/clearances", ci, reg).want(t, 200, "").body["id"].(string)
				f.do("POST", "/v1/clearances/"+id+"/clear", "user:erin", nil).want(t, 200, "")
				runs := func() bool {
					l, err := f.core.Store.LastApplied(context.Background(), "prod-a", "prod", "gate-api")
					return err == nil && l.ChangeID == id
				}
				send := func(who string, applied bool) map[string]any {
					body := scopeOutcome("argocd-agent", id, scopeTree, applied, map[string]any{"cluster": "prod-a", "environment": "prod"})
					body["record"].(map[string]any)["source"] = map[string]any{"name": "argocd-agent", "event_id": "op-1"}
					return f.do("POST", "/v1/records", who, body).want(t, 200, "").body
				}
				seqs := map[string]any{}
				order := []string{b, a}
				if !outsideFirst {
					order = []string{a, b}
				}
				for _, who := range order {
					got := send(who, who == a)
					if got["duplicate"] == true {
						t.Fatalf("%s: answered as a duplicate: %v", who, got)
					}
					seqs[who] = got["seq"]
					if counted := lastScopeRecord(f)["unattached"] == nil; counted != (who == a) {
						t.Errorf("%s: counted %v", who, counted)
					}
				}
				if !runs() {
					t.Error("the real outcome did not count")
				}
				n := len(f.records())
				for _, who := range order { // each again: its own first answer
					if got := send(who, who == a); got["duplicate"] != true || got["seq"] != seqs[who] {
						t.Errorf("%s again: %v, want a duplicate of seq %v", who, got, seqs[who])
					}
				}
				if len(f.records()) != n || !runs() {
					t.Errorf("%d new records after the repeats, runs %v", len(f.records())-n, runs())
				}
			})
		}
	}
}

// The body cannot say that a report does not count: the member is the core's.
func TestAProviderCannotSendUnattached(t *testing.T) {
	f := protectionFixture(t, "")
	b := scopeException("agent-prod", "", inProd)
	b["record"].(map[string]any)["unattached"] = "x"
	f.do("POST", "/v1/records", agentProd, b).want(t, 400, "")
}

func TestUnscopedReportersAreNamed(t *testing.T) {
	ps, err := server.ParseProviders(protectionProviders)
	if err != nil {
		t.Fatal(err)
	}
	ps = append(ps, server.Provider{Name: "plugin"}, server.Provider{Name: "gateway", Kinds: []string{"tool.call"}})
	if named, anyKind := server.UnscopedReporters(ps); !slices.Equal(named, []string{"argo-gate"}) || !slices.Equal(anyKind, []string{"plugin"}) {
		t.Errorf("%v %v", named, anyKind)
	}
}

// noteProviders are the providers of one example in the upgrade note, read from the page, so that the page cannot differ from the check.
func noteProviders(t *testing.T, example string) []server.Provider {
	t.Helper()
	page, err := os.ReadFile("../../docs/upgrade/notes-0-80-to-0-81.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(page), "# example: "+example+"\n")
	body, _, end := strings.Cut(rest, "```")
	if !ok || !end {
		t.Fatalf("the note has no example %q", example)
	}
	var doc struct {
		Providers []map[string]any `yaml:"providers"`
	}
	if err := yaml.Unmarshal([]byte(body), &doc); err != nil || len(doc.Providers) == 0 {
		t.Fatalf("example %q: %v, %d providers", example, err, len(doc.Providers))
	}
	b, err := json.Marshal(doc.Providers)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := server.ParseProviders(string(b))
	if err != nil {
		t.Fatalf("the core refuses example %q: %v", example, err)
	}
	return ps
}

func noteFixture(t *testing.T, ps []server.Provider) *fixture { return noteFixtureOn(t, ps, "") }

func noteFixtureOn(t *testing.T, ps []server.Provider, dsn string) *fixture {
	t.Helper()
	cfg := core.Config{Memory: dsn == "", DSN: dsn, Version: "test", Providers: ps, Auth: core.DevAuthenticator(), MaxClockSkew: -1}
	cfg.Gate.Verifiers = []string{"app-*-cicd/pipeline-runner"}
	cfg.Gate.VerifierAppBindingOff = true
	cfg.Gate.Protected = []string{"prod-a/prod", "prod-b/prod"}
	cfg.Signer, cfg.TokenIssuer, cfg.TokenTTL = signer(t), "clearance", 15*time.Minute
	return newFixture(t, cfg)
}

// noteDeploy clears a change on the cluster and reports its apply as the sender: did the report count?
func noteDeploy(t *testing.T, f *fixture, provider, principal, cluster string) bool {
	t.Helper()
	reg := registration(headSHA)
	reg["treeDigest"], reg["cluster"] = scopeTree, cluster
	id := f.do("POST", "/v1/clearances", ci, reg).want(t, 200, "").body["id"].(string)
	f.do("POST", "/v1/clearances/"+id+"/clear", "user:erin", nil).want(t, 200, "")
	f.do("POST", "/v1/records", principal, scopeOutcome(provider, id, scopeTree, true, map[string]any{"cluster": cluster, "environment": "prod"})).want(t, 200, "")
	l, err := f.core.Store.LastApplied(context.Background(), cluster, "prod", "gate-api")
	runs := err == nil && l.ChangeID == id
	if counted := lastScopeRecord(f)["unattached"] == nil; counted != runs {
		t.Fatalf("counted %v, but the target runs the change: %v", counted, runs)
	}
	return runs
}

// The upgrade note's examples do what it says, and so does a missing entry.
func TestTheUpgradeNotesEntries(t *testing.T) {
	const agent, agentB, hook = "clearance-system/clearance-argocd-agent", "prod-b/clearance-system/clearance-argocd-agent", "argocd/deploy-report"
	for _, c := range []struct {
		example, provider, principal, cluster string
		counts                                bool
	}{
		{"one-agent", "argocd-agent", agent, "prod-a", true},
		{"several-clusters", "argocd-agent", agent, "prod-a", true},
		{"several-clusters", "argocd-agent", agentB, "prod-b", true},
		{"several-clusters", "argocd-agent", agent, "prod-b", false},
		{"several-clusters", "argocd-agent", agentB, "prod-a", false},
		{"hook-beside-agent", "argocd-agent", agent, "prod-a", true},
		{"hook-beside-agent", "sync-hook", hook, "prod-a", true},
	} {
		t.Run(c.example+" "+c.principal+" "+c.cluster, func(t *testing.T) {
			ps := noteProviders(t, c.example)
			if named, anyKind := server.UnscopedReporters(ps); len(named)+len(anyKind) != 0 {
				t.Errorf("the start warning names %v %v", named, anyKind)
			}
			f := noteFixture(t, ps)
			if got := noteDeploy(t, f, c.provider, c.principal, c.cluster); got != c.counts {
				t.Errorf("counted: %v, want %v", got, c.counts)
			}
			if empty := !strings.Contains(scopeMetrics(t, f), "clearance_reports_not_acted_on_total{"); empty != c.counts {
				t.Errorf("the counter is empty: %v", empty)
			}
		})
	}
	t.Run("the hook without its entry", func(t *testing.T) {
		ps := noteProviders(t, "hook-beside-agent")
		ps[1].Protection = nil
		if named, _ := server.UnscopedReporters(ps); !slices.Equal(named, []string{"sync-hook"}) {
			t.Errorf("the start warning names %v", named)
		}
		if noteDeploy(t, noteFixture(t, ps), "sync-hook", hook, "prod-a") {
			t.Error("the hook's report counted on a cluster that the agent's entry names")
		}
	})
	t.Run("nobody has an entry", func(t *testing.T) {
		ps := noteProviders(t, "hook-beside-agent")
		ps[0].Protection, ps[1].Protection = nil, nil
		if !noteDeploy(t, noteFixture(t, ps), "sync-hook", hook, "prod-a") {
			t.Error("without any entry the hook's report must count, as before")
		}
	})
	t.Run("the order of the two providers", func(t *testing.T) {
		ps := noteProviders(t, "hook-beside-agent")
		noteFixture(t, ps).do("PUT", "/v1/protection/prod-a", agent, pairs("gate-api/prod")).want(t, 200, "")
		slices.Reverse(ps)
		noteFixture(t, ps).do("PUT", "/v1/protection/prod-a", agent, pairs("gate-api/prod")).want(t, 403, "")
	})
	t.Run("a workspace report", func(t *testing.T) {
		ps := noteProviders(t, "one-agent")
		workspace := map[string]any{"workspace": map[string]any{"backend": "s3", "key": "prod/network.tfstate", "name": "default"}}
		f := noteFixture(t, ps)
		f.do("POST", "/v1/records", agent, scopeException("argocd-agent", "", workspace)).want(t, 200, "")
		if lastScopeRecord(f)["unattached"] == nil {
			t.Error("with an entry a report without a cluster must not count")
		}
		ps[0].Protection = nil
		f = noteFixture(t, ps)
		f.do("POST", "/v1/records", agent, scopeException("argocd-agent", "", workspace)).want(t, 200, "")
		if u := lastScopeRecord(f)["unattached"]; u != nil {
			t.Errorf("without an entry a workspace report must count: %v", u)
		}
	})
}

// An outcome that does not count still reaches the signer's hook. No attestation comes of it, not when the same event is sent again and
// not when a restarted core catches up; the cluster's own agent's outcome is attested.
func TestAnOutcomeThatDoesNotCountIsNotAttested(t *testing.T) {
	ctx := context.Background()
	ps, err := server.ParseProviders(protectionProviders)
	if err != nil {
		t.Fatal(err)
	}
	cfg := core.Config{Memory: true, Version: "test", Providers: ps, Auth: core.DevAuthenticator(), MaxClockSkew: -1}
	cfg.Gate.Verifiers = []string{"app-*-cicd/pipeline-runner"}
	cfg.Gate.VerifierAppBindingOff = true
	cfg.Gate.Protected = []string{"hangar-prod/prod"}
	sg := signer(t)
	cfg.Signer, cfg.TokenIssuer, cfg.TokenTTL, cfg.Attest = sg, "clearance", 15*time.Minute, &attest.Static{Signer: sg}
	f := newFixture(t, cfg)
	id := scopeChange(t, f, true, false)
	attested := func() bool {
		f.core.Attestor.Drain(ctx)
		if err := f.core.Attestor.Catchup(ctx); err != nil {
			t.Fatal(err)
		}
		f.core.Attestor.Drain(ctx)
		_, err := f.core.Store.Attestation(ctx, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
		return err == nil
	}
	body := scopeOutcome("agent-dev", id, scopeTree, true, inProd)
	body["record"].(map[string]any)["source"] = map[string]any{"name": "s", "event_id": "e-1"}
	for i := range 2 {
		a := f.do("POST", "/v1/records", agentDev, body).want(t, 200, "")
		if (a.body["duplicate"] == true) != (i == 1) {
			t.Fatalf("post %d: %v", i+1, a.body)
		}
		if attested() {
			t.Fatalf("post %d: another cluster's outcome is attested", i+1)
		}
	}
	f.do("POST", "/v1/records", agentProd, scopeOutcome("agent-prod", id, scopeTree, true, inProd)).want(t, 200, "")
	if !attested() {
		t.Fatal("the cluster's own outcome is not attested")
	}
}

// keptToken is a signed-in CLI's token store.
type keptToken struct{ s personcli.Stored }

func (k *keptToken) Get() (personcli.Stored, error) { return k.s, nil }
func (k *keptToken) Set(s personcli.Stored) error   { k.s = s; return nil }
func (k *keptToken) Delete() error                  { return nil }

// The upgrade note's command that lists the senders, as the page has it: the CLI against a real read API, and jq.
func TestTheUpgradeNotesListOfSenders(t *testing.T) {
	jq, err := exec.LookPath("jq")
	if err != nil {
		t.Skip("no jq")
	}
	dsn := pgDSN(t)
	f := noteFixtureOn(t, noteProviders(t, "one-agent"), dsn)
	const agent = "clearance-system/clearance-argocd-agent"
	dest := map[string]any{"cluster": "prod-a", "environment": "prod"}
	f.do("POST", "/v1/records", agent, scopeOutcome("argocd-agent", "", scopeTree, true, dest)).want(t, 200, "")
	f.do("POST", "/v1/records", agent, scopeException("argocd-agent", "", dest)).want(t, 200, "")
	f.do("POST", "/v1/records", agent, scopeException("argocd-agent", "", map[string]any{"workspace": map[string]any{"backend": "s3",
		"key": "prod/network.tfstate", "name": "default"}})).want(t, 200, "")
	f.do("POST", "/v1/records", agent, scopeDegraded("argocd-agent", "", dest)).want(t, 200, "")

	rd, err := pg.OpenReader(context.Background(), dsn, pg.Options{MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rd.Close)
	srv, err := api.New(api.Options{Store: &api.PG{R: rd}, Log: quiet, Access: &api.Access{Auditors: []string{"user:auditor"}},
		Auth: authn.AuthenticatorFunc(func(context.Context, string) (authn.Principal, error) {
			return authn.Principal{ID: "user:auditor", Kind: authn.KindPerson}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	claims, _ := json.Marshal(map[string]any{"iss": "https://idp.example", "aud": "clearance", "sub": "a", "preferred_username": "auditor",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()})
	enc := base64.RawURLEncoding.EncodeToString
	kept := &keptToken{personcli.Stored{IDToken: enc([]byte(`{"alg":"ES256"}`)) + "." + enc(claims) + "." + enc([]byte("sig")), SavedAt: time.Now().Unix()}}

	page, err := os.ReadFile("../../docs/upgrade/notes-0-80-to-0-81.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\n +clearance evidence (--tool deploy\.outcome [^|]*?) \|\n +jq -r '([^']*)' \| sort \| uniq -c\n`).FindSubmatch(page)
	if m == nil {
		t.Fatal("the note has no such command")
	}
	run := func(tool string) string {
		t.Helper()
		var out, errs bytes.Buffer
		env := &personcli.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errs, Store: kept, HTTP: personcli.NewHTTP(10 * time.Second),
			StreamHTTP: personcli.NewHTTP(0), Now: time.Now, Sleep: func(ctx context.Context, _ time.Duration) error { return ctx.Err() },
			Getenv: func(k string) string { return map[string]string{"CLEARANCE_API_URL": hs.URL}[k] }, Version: "test", Prog: "clearance"}
		args := strings.Fields(strings.Replace(string(m[1]), "deploy.outcome", tool, 1))
		if code := env.EvidenceList(context.Background(), args); code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, errs.String())
		}
		cmd := exec.Command(jq, "-r", string(m[2]))
		cmd.Stdin = &out
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("jq: %v: %s", err, b)
		}
		return string(b)
	}
	line := "argocd-agent\t" + agent + "\tprod-a\n"
	for tool, want := range map[string]string{"deploy.outcome": line, "deploy.exception": fmt.Sprintf("argocd-agent\t%s\tno cluster\n", agent) + line,
		"deploy.degraded": line} {
		if got := run(tool); got != want {
			t.Errorf("%s:\n%q, want\n%q", tool, got, want)
		}
	}
}

// A change's id can be computed from the pull request before the change is registered. A report that names it then says that it was not
// known, and stays a report about its own destination, with its window and outage policy. The change that comes later has nothing of it,
// in the gate and in a packet.
func TestAReportBeforeTheChangeIsRegisteredIsNotAboutIt(t *testing.T) {
	build := func(t *testing.T, f *fixture) *packet.Packet {
		t.Helper()
		now := time.Now().UTC()
		res, err := packet.Build(context.Background(), f.core.Store, packet.Params{From: now.Add(-time.Hour), To: now.Add(time.Hour), Now: now.Add(time.Hour), Version: "test"})
		if err != nil {
			t.Fatal(err)
		}
		return res.Packet
	}
	row := func(t *testing.T, pk *packet.Packet, id string) string {
		t.Helper()
		for _, c := range pk.Changes {
			if c.ID == id {
				c.FirstTS, c.Seqs, c.Request = "", nil, nil // when and where in the chain it was registered
				b, _ := json.Marshal(c)
				return string(b)
			}
		}
		t.Fatalf("no row for %s", id)
		return ""
	}
	alone := protectionFixture(t, "")
	id := scopeChange(t, alone, false, false) // the id that this registration gives
	want := row(t, build(t, alone), id)
	for name, report := range map[string]func(id string) map[string]any{
		"exception": func(id string) map[string]any { return scopeException("agent-dev", id, inDev) },
		"degraded":  func(id string) map[string]any { return scopeDegraded("agent-dev", id, inDev) },
		"outcome":   func(id string) map[string]any { return scopeOutcome("agent-dev", id, scopeTree, false, inDev) },
	} {
		t.Run(name, func(t *testing.T) {
			f := protectionFixture(t, "")
			f.core.Gate.Config.Admins, f.core.Gate.Config.Protected = []string{"user:admin"}, []string{"hangar-prod/prod", "hangar-dev/dev"}
			f.do("POST", "/v1/breakglass", "user:admin", map[string]any{"reason": "a repair", "ttl": "45m", "cluster": "hangar-dev", "env": "dev"}).want(t, 200, "")
			f.do("POST", "/v1/records", agentDev, report("")).want(t, 200, "")
			none := lastScopeRecord(f)
			f.do("POST", "/v1/records", agentDev, report(id)).want(t, 200, "")
			last := lastScopeRecord(f)
			if u, _ := last["unattached"].(string); evidence.StandingOf(last) != evidence.ReportNotItsChange || !strings.HasPrefix(u, "no such change") {
				t.Errorf("a reader takes it as the change's: %v", last["unattached"])
			}
			// The gate treats it as one that names no change.
			for _, k := range []string{"breakglass", "outage_policy"} {
				if a, b := fmt.Sprint(none[k]), fmt.Sprint(last[k]); a != b {
					t.Errorf("%s: %s, and %s for a report that names no change", k, b, a)
				}
			}
			if name != "outcome" && last["breakglass"] == nil {
				t.Error("the report is not tied to its own destination's window")
			}
			if got := scopeChange(t, f, false, false); got != id {
				t.Fatalf("registered as %s, not %s", got, id)
			}
			if a := f.do("GET", "/v1/clearances/"+id, ci, nil).want(t, 200, ""); a.body["state"] != "holding" || a.body["outcome"] != nil {
				t.Errorf("state %v, outcome %v", a.body["state"], a.body["outcome"])
			}
			pk := build(t, f)
			if got := row(t, pk, id); got != want {
				t.Errorf("the change's row:\n%s\nwithout the report:\n%s", got, want)
			}
			seq, _ := gate.SeqInt(last["seq"])
			placed := false
			for _, c := range pk.Changes {
				placed = placed || c.ID == fmt.Sprintf("seq-%d", seq)
			}
			for _, x := range pk.Exceptions.Rows {
				placed = placed || x.Seq == seq
			}
			if !placed || len(pk.NotCounted) != 1 || pk.NotCounted[0].Seq != seq {
				t.Errorf("the report has a place of its own: %v; listed: %+v", placed, pk.NotCounted)
			}
		})
	}
}
