package collector

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/providers/observe-k8s/auditpolicy"
)

func detail(nss ...string) rigOpt { return func(c *Config, _ *Deps) { c.DetailNS = nss } }

// metaEv is a write as a Metadata rule records it: the object's name, and no body.
func metaEv(user, verb, resource, ns, name string, extra map[string]any) map[string]any {
	e := auditEv(user, "example/v1", verb, resource, ns, name, 200, map[string]any{"level": "Metadata"})
	for k, v := range extra {
		e[k] = v
	}
	return e
}

func refOf(resource, ns, name, sub string) map[string]any {
	return map[string]any{"resource": resource, "namespace": ns, "name": name, "subresource": sub}
}

func groupRef(group, resource, ns, name string) map[string]any {
	return map[string]any{"apiGroup": group, "resource": resource, "namespace": ns, "name": name}
}

const (
	undetailedShop = `clearance_observe_undetailed_writes_total{object_namespace="shop"} `
	missingShop    = `clearance_observe_audit_detail_missing{object_namespace="shop"} `
	missingPay     = `clearance_observe_audit_detail_missing{object_namespace="payments"} `
)

// What counts as a write recorded without its content, one event at a time.
func TestUndetailedWrites(t *testing.T) {
	const person = human
	body := configMap("shop", "cfg", "2", map[string]any{"k": "v"})
	for _, c := range []struct {
		name  string
		ev    map[string]any
		want  string
		infer bool
	}{
		{"a patch at Metadata", metaEv(person, "patch", "deployments", "shop", "web", nil), "1", false},
		{"a custom resource", metaEv(person, "update", "widgets", "shop", "w", nil), "1", false},
		{"a delete at Metadata", metaEv(person, "delete", "deployments", "shop", "web", nil), "1", false},
		{"no level and no body", metaEv(person, "patch", "deployments", "shop", "web", map[string]any{"level": ""}), "1", false},
		{"no level, a body", metaEv(person, "update", "configmaps", "shop", "cfg", map[string]any{"level": "", "responseObject": body}), "0", false},
		{"a patch at Request with no body", metaEv(person, "patch", "deployments", "shop", "web", map[string]any{"level": "Request"}), "0", false},
		{"a delete at RequestResponse with no body", metaEv(person, "delete", "deployments", "shop", "web", map[string]any{"level": "RequestResponse"}), "0", false},
		{"a status write", metaEv(person, "patch", "deployments", "shop", "web", map[string]any{"objectRef": refOf("deployments", "shop", "web", "status")}), "0", false},
		{"a Secret", metaEv(person, "update", "secrets", "shop", "db", nil), "0", false},
		{"a governed namespace not listed", metaEv(person, "patch", "deployments", "payments", "web", nil), "0", false},
		{"a refused write", metaEv(person, "patch", "deployments", "shop", "web", map[string]any{"responseStatus": map[string]any{"code": 403}}), "0", false},
		{"a dry run", metaEv(person, "patch", "deployments", "shop", "web", map[string]any{"requestURI": "/apis/apps/v1/namespaces/shop/deployments/web?dryRun=All"}), "0", false},
		{"a lease", metaEv(person, "update", "leases", "shop", "l", map[string]any{"objectRef": groupRef("coordination.k8s.io", "leases", "shop", "l")}), "0", false},
		{"a core event", metaEv(person, "create", "events", "shop", "e", nil), "0", false},
		{"an event in its own group", metaEv(person, "create", "events", "shop", "e", map[string]any{"objectRef": groupRef("events.k8s.io", "events", "shop", "e")}), "0", false},
		{"a custom resource called leases", metaEv(person, "update", "leases", "shop", "l", map[string]any{"objectRef": groupRef("example.com", "leases", "shop", "l")}), "1", false},
		{"a custom resource called events", metaEv(person, "create", "events", "shop", "e", map[string]any{"objectRef": groupRef("example.com", "events", "shop", "e")}), "1", false},
		{"a read", metaEv(person, "get", "deployments", "shop", "web", nil), "0", false},
		{"an earlier stage", metaEv(person, "patch", "deployments", "shop", "web", map[string]any{"stage": "RequestReceived"}), "0", false},
		{"out of scope: a controller's own child", metaEv("system:serviceaccount:kube-system:replicaset-controller", "create", "pods", "shop", "web-1", nil), "0", false},
		{"a patch whose level the reader made up", metaEv(person, "patch", "deployments", "shop", "web", nil), "1", true},
		{"a delete whose level the reader made up", metaEv(person, "delete", "deployments", "shop", "web", nil), "0", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, detail("shop"), func(cfg *Config, _ *Deps) { cfg.LevelInferred = c.infer })
			r.push(c.ev)
			if r.drain() != 1 {
				t.Fatal("the event was not handled")
			}
			wantLines(t, scrape(t, r.c), undetailedShop+c.want)
			wantLines(t, scrape(t, r.c), missingShop+c.want)
		})
	}
}

// A namespace the rule set does not govern is out of scope even when it is listed; a write a noise rule drops is governed.
func TestUndetailedFollowsThePipelinesScope(t *testing.T) {
	r := newRig(t, detail("orders", "argocd"))
	r.push(metaEv(human, "patch", "deployments", "orders", "web", nil), metaEv(argo, "patch", "applications", "argocd", "shop", nil))
	r.drain()
	if c := r.c.Counters(); c.Filtered["argo-application-bookkeeping"] != 1 || c.OutOfScope[cluster] != 1 {
		t.Fatalf("the events are not what this test is about: %+v", c)
	}
	wantLines(t, scrape(t, r.c), `clearance_observe_undetailed_writes_total{object_namespace="orders"} 0`, `clearance_observe_undetailed_writes_total{object_namespace="argocd"} 1`)
}

// One write is one: audited at two stages, posted twice because the core was down, or held before it is decided.
func TestUndetailedCountsAWriteOnce(t *testing.T) {
	r := newRig(t, detail("shop"))
	done := metaEv(human, "patch", "deployments", "shop", "web", nil)
	received := map[string]any{}
	for k, v := range done {
		received[k] = v
	}
	received["stage"] = "RequestReceived"
	r.push(received, done)
	r.core.fail = errBoom
	if _, err := r.c.ProcessOnce(context.Background()); !errors.Is(err, errBoom) {
		t.Fatalf("posting did not fail: %v", err)
	}
	wantLines(t, scrape(t, r.c), undetailedShop+"0")
	r.core.fail = nil
	r.drain()
	wantLines(t, scrape(t, r.c), undetailedShop+"1")

	r = newRig(t, detail("shop"))
	r.push(metaEv(argo, "patch", "configmaps", "shop", "cfg", map[string]any{"responseObject": stampedConfigMap("clr_late")}))
	r.drain()
	if len(r.c.held) != 1 {
		t.Fatal("the event is not held")
	}
	wantLines(t, scrape(t, r.c), undetailedShop+"0")
	r.advance(4 * time.Minute)
	r.drain()
	wantLines(t, scrape(t, r.c), undetailedShop+"1")
}

// The last undetailed write is committed with the cursor: a restart neither forgets it nor makes it younger, and it is over
// an hour after it arrived. A health record in between, which commits the same state, keeps it.
func TestLastUndetailedWriteSurvivesARestartAndEndsAfterAnHour(t *testing.T) {
	dir := t.TempDir()
	r := newRigIn(t, dir, detail("shop"))
	r.advance(10 * time.Minute)
	r.push(metaEv(human, "patch", "deployments", "shop", "web", nil))
	r.drain()
	r.health()
	r.q.Close()

	arrived := t0.Add(10 * time.Minute)
	r = newRigIn(t, dir, detail("shop"))
	at := func(d time.Duration) []DetailGap { return r.c.DetailGaps(arrived.Add(d)) }
	if got := at(time.Hour - time.Second); !reflect.DeepEqual(got, []DetailGap{{Namespace: "shop", LastWrite: arrived}}) {
		t.Fatalf("just inside the hour: %+v", got)
	}
	if got := at(time.Hour); len(got) != 0 {
		t.Fatalf("an hour after the last one: %+v", got)
	}
	// a later detailed write does not end it, and a later commit drops it once it is over
	r.advance(80 * time.Minute)
	r.push(auditEv(human, "kubectl/v1", "patch", "deployments", "shop", "web", 200, nil))
	r.drain()
	if len(r.c.meta.Undetailed) != 0 {
		t.Errorf("kept past the hour: %v", r.c.meta.Undetailed)
	}
	r.q.Close()
	r = newRigIn(t, dir) // the namespace is no longer listed
	if got := at(0); len(got) != 0 {
		t.Errorf("not configured: %+v", got)
	}
}

// Neither the writes nor a mirror that misses a namespace changes the evidence: every record, the health record and its checks included, is byte for byte what a
// collector that judges no namespace posts for the same events.
func TestUndetailedWritesChangeNoRecord(t *testing.T) {
	evs := []map[string]any{heartbeatEvent(t0, "Metadata"), metaEv(human, "patch", "deployments", "shop", "web", nil),
		metaEv(human, "delete", "configmaps", "shop", "cfg", nil), metaEv(argo, "patch", "applications", "argocd", "shop", nil)}
	mirror := func(c *Config, d *Deps) {
		c.PolicyCM, d.Kube = "kube-system/audit-policy", &policyKube{policy: policyFor(t, "shop")}
		d.Policy = func([]byte) ([]string, error) { return nil, nil }
		d.PolicyDetail = func([]byte, []string) ([]string, error) { return []string{"payments"}, nil }
	}
	run := func(opts ...rigOpt) (*rig, string) {
		r := hbRig(t, append(opts, mirror)...)
		r.push(evs...)
		r.drain()
		state, _ := r.health()
		if err := r.c.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
		return r, state
	}
	off, offState := run()
	on, onState := run(detail("shop", "argocd", "payments"))
	wantLines(t, scrape(t, on.c), undetailedShop+"2", missingShop+"1", missingPay+"1")
	if offState != "healthy" || onState != "healthy" {
		t.Errorf("the feed is %s without the count and %s with it", offState, onState)
	}
	if a, b := off.core.all(), on.core.all(); len(off.core.kind("observation")) != 2 || !bytes.Equal(a, b) {
		t.Errorf("the records differ:\n%s\n%s", a, b)
	}
}

// The label's values are the configured names and no other; nothing configured is no series. A pattern is skipped, and said once.
func TestDetailNamespacesBoundTheLabel(t *testing.T) {
	ev := metaEv(human, "patch", "deployments", "shop", "web", nil)
	r := newRig(t)
	r.push(ev)
	r.drain()
	if m := scrape(t, r.c); strings.Contains(m, "undetailed") {
		t.Errorf("nothing is configured:\n%s", m)
	}
	var log bytes.Buffer
	nss := []string{"sho*", "pay?ents", "[a]", "argocd", "argocd"}
	r = newRig(t, detail(nss...), func(c *Config, _ *Deps) { c.Log = slog.New(slog.NewTextHandler(&log, nil)) })
	r.push(ev, metaEv(human, "patch", "deployments", "argocd", "server", nil))
	r.drain()
	m := scrape(t, r.c)
	wantLines(t, m, `clearance_observe_undetailed_writes_total{object_namespace="argocd"} 1`)
	if n := strings.Count(m, "clearance_observe_undetailed_writes_total{"); n != 1 {
		t.Errorf("%d series, want argocd's only:\n%s", n, m)
	}
	if n := strings.Count(log.String(), "an exact name, not a pattern"); n != 3 || nss[0] != "sho*" {
		t.Errorf("%d lines for 3 patterns (the caller's list is %v):\n%s", n, nss, log.String())
	}
}

// policyKube serves the audit policy mirror and counts the calls; block makes it answer only when the call is given up.
type policyKube struct {
	noKube
	policy string
	err    error
	block  bool
	gets   int
}

func (k *policyKube) Get(ctx context.Context, _ string) (map[string]any, error) {
	k.gets++
	if k.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return map[string]any{"data": map[string]any{"audit-policy.yaml": k.policy}}, k.err
}

func policyFor(t *testing.T, nss ...string) string {
	t.Helper()
	b, err := auditpolicy.Render(auditpolicy.Params{ProtectedNamespaces: nss})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// mirrorRig judges shop and payments against k's policy, and logs to the buffer.
func mirrorRig(t *testing.T, k *policyKube) (*rig, *bytes.Buffer) {
	var log bytes.Buffer
	return newRig(t, detail("shop", "payments"), func(c *Config, d *Deps) {
		c.PolicyCM, d.Kube = "kube-system/audit-policy", k
		c.Log = slog.New(slog.NewTextHandler(&log, nil))
		d.PolicyDetail = func(raw []byte, nss []string) ([]string, error) {
			p, err := auditpolicy.Parse(raw)
			if err != nil {
				return nil, err
			}
			return auditpolicy.Undetailed(p, nss), nil
		}
	}), &log
}

func wantLog(t *testing.T, log *bytes.Buffer, level, text string, n int) {
	t.Helper()
	got := 0
	for _, l := range strings.Split(log.String(), "\n") {
		if strings.Contains(l, "level="+level) && strings.Contains(l, text) {
			got++
		}
	}
	if got != n {
		t.Errorf("%d %s lines with %q, want %d:\n%s", got, level, text, n, log)
	}
}

const (
	gapOpens  = "does not record this namespace's writes"
	gapCloses = "the audit detail gap is over"
	noAnswer  = "no answer from the audit policy mirror yet"
)

// The gauge is 1 from the mirror, from the events and from both, each namespace by itself; the event part ends on the hour with
// no pass in between, and a scrape asks the API nothing. One line when a gap opens, whatever its reasons become, and one when it
// closes.
func TestAuditDetailGauge(t *testing.T) {
	k := &policyKube{policy: policyFor(t, "shop")}
	r, log := mirrorRig(t, k)
	ctx := context.Background()
	r.c.JudgeDetail(ctx)
	wantLines(t, scrape(t, r.c), missingShop+"0", missingPay+"1")
	wantLog(t, log, "WARN", gapOpens, 1)
	wantLog(t, log, "WARN", `namespace=payments why="the policy mirror would not record them" fix="observe-k8s policy render --namespaces shop,payments (add any other namespace the policy already lists)`, 1)

	for _, ns := range []string{"shop", "payments", "shop"} { // payments: now from both
		r.push(metaEv(human, "patch", "deployments", ns, "web", nil))
		r.drain()
		r.c.JudgeDetail(ctx)
	}
	if got, want := r.c.DetailGaps(t0), []DetailGap{{Namespace: "payments", LastWrite: t0, Mirror: true}, {Namespace: "shop", LastWrite: t0}}; !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, want %+v", got, want)
	}
	wantLog(t, log, "WARN", gapOpens, 2)
	wantLog(t, log, "WARN", `namespace=shop why="writes arrived without it"`, 1)

	k.policy = policyFor(t, "shop", "payments")
	r.advance(time.Hour - time.Second)
	r.c.JudgeDetail(ctx)
	gets := k.gets
	wantLines(t, scrape(t, r.c), missingShop+"1", missingPay+"1")
	r.advance(time.Second)
	wantLines(t, scrape(t, r.c), missingShop+"0", missingPay+"0")
	if k.gets != gets || gets == 0 {
		t.Errorf("a scrape called the API: %d calls, then %d", gets, k.gets)
	}
	wantLog(t, log, "INFO", gapCloses, 0)
	r.c.JudgeDetail(ctx)
	r.c.JudgeDetail(ctx)
	wantLog(t, log, "INFO", gapCloses, 2)
	wantLog(t, log, "WARN", gapOpens, 2)

	// a gap that opens again is said again
	r.push(metaEv(human, "patch", "deployments", "shop", "web", nil))
	r.drain()
	r.c.JudgeDetail(ctx)
	wantLog(t, log, "WARN", "namespace=shop ", 2)
}

// A mirror that cannot be read or judged keeps its last answer: 1 stays 1, 0 stays 0, and neither is logged as a change.
func TestAFailedMirrorReadKeepsTheLastAnswer(t *testing.T) {
	k := &policyKube{policy: policyFor(t, "shop")}
	r, log := mirrorRig(t, k)
	r.c.JudgeDetail(context.Background())
	for _, bad := range []policyKube{{err: errBoom}, {policy: "kind: Nope"}, {}} {
		k.policy, k.err = bad.policy, bad.err
		r.c.JudgeDetail(context.Background())
		wantLines(t, scrape(t, r.c), missingShop+"0", missingPay+"1")
	}
	wantLog(t, log, "INFO", gapCloses, 0)
	wantLog(t, log, "WARN", gapOpens, 1)
	wantLog(t, log, "WARN", noAnswer, 0)
	k.policy, k.err = policyFor(t, "shop", "payments"), nil
	r.c.JudgeDetail(context.Background())
	wantLines(t, scrape(t, r.c), missingShop+"0", missingPay+"0")
	wantLog(t, log, "INFO", gapCloses, 1)
}

// Before the mirror's first good read the gauge follows the events alone, and the log says once that the mirror has not
// answered. A read that hangs is given up.
func TestBeforeTheMirrorIsRead(t *testing.T) {
	k := &policyKube{block: true}
	r, log := mirrorRig(t, k)
	r.c.detailTimeout = 20 * time.Millisecond
	wantLines(t, scrape(t, r.c), missingShop+"0", missingPay+"0")
	done := make(chan struct{})
	go func() { r.c.JudgeDetail(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a mirror that does not answer holds the start")
	}
	k.block, k.err = false, errBoom
	r.push(metaEv(human, "patch", "deployments", "shop", "web", nil))
	r.drain()
	r.c.JudgeDetail(context.Background())
	wantLines(t, scrape(t, r.c), missingShop+"1", missingPay+"0")
	wantLog(t, log, "WARN", noAnswer, 1)
	k.policy, k.err = policyFor(t, "shop"), nil
	r.c.JudgeDetail(context.Background())
	wantLines(t, scrape(t, r.c), missingShop+"1", missingPay+"1")
	wantLog(t, log, "WARN", noAnswer, 1)
}

// With no mirror configured the events are all there is, and nothing is said of a mirror.
func TestNoMirrorFollowsTheEvents(t *testing.T) {
	k := &policyKube{policy: policyFor(t, "shop")}
	r, log := mirrorRig(t, k)
	r.c.cfg.PolicyCM = ""
	r.push(metaEv(human, "patch", "deployments", "shop", "web", nil))
	r.drain()
	r.c.JudgeDetail(context.Background())
	wantLines(t, scrape(t, r.c), missingShop+"1", missingPay+"0")
	wantLog(t, log, "WARN", noAnswer, 0)
	if k.gets != 0 {
		t.Errorf("%d calls", k.gets)
	}
}

// The health pass judges the mirror even when the core refuses the health record.
func TestHealthJudgesTheDetailFirst(t *testing.T) {
	r, _ := mirrorRig(t, &policyKube{policy: policyFor(t, "shop")})
	r.core.fail = errBoom
	if err := r.c.HealthOnce(context.Background()); !errors.Is(err, errBoom) {
		t.Fatalf("%v", err)
	}
	wantLines(t, scrape(t, r.c), missingPay+"1")
}
