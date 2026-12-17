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

const undetailedShop = `clearance_observe_undetailed_writes_total{object_namespace="shop"} `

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
			gaps, err := r.c.DetailGaps(context.Background(), t0)
			if err != nil || (len(gaps) == 1) != (c.want == "1") {
				t.Errorf("gaps %+v %v", gaps, err)
			}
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
	at := func(d time.Duration) []DetailGap {
		gaps, err := r.c.DetailGaps(context.Background(), arrived.Add(d))
		if err != nil {
			t.Fatal(err)
		}
		return gaps
	}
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

// Counting changes nothing in the evidence: every record, the health record and its checks included, is byte for byte what a
// collector that judges no namespace posts for the same events.
func TestUndetailedWritesChangeNoRecord(t *testing.T) {
	evs := []map[string]any{heartbeatEvent(t0, "Metadata"), metaEv(human, "patch", "deployments", "shop", "web", nil),
		metaEv(human, "delete", "configmaps", "shop", "cfg", nil), metaEv(argo, "patch", "applications", "argocd", "shop", nil)}
	run := func(opts ...rigOpt) (*rig, string) {
		r := hbRig(t, opts...)
		r.push(evs...)
		r.drain()
		state, _ := r.health()
		if err := r.c.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
		return r, state
	}
	off, offState := run()
	on, onState := run(detail("shop", "argocd"))
	wantLines(t, scrape(t, on.c), undetailedShop+"2")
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
	nss := []string{"sho*", "pay?ents", "[a]", "argocd"}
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

type policyKube struct {
	noKube
	policy string
	err    error
}

func (k policyKube) Get(context.Context, string) (map[string]any, error) {
	return map[string]any{"data": map[string]any{"audit-policy.yaml": k.policy}}, k.err
}

// The mirror is early: it names a namespace before any write, beside what the events show. A mirror that cannot be read is an
// error, and the events' gaps are still there.
func TestDetailGapsReadTheMirror(t *testing.T) {
	policy, err := auditpolicy.Render(auditpolicy.Params{ProtectedNamespaces: []string{"shop"}})
	if err != nil {
		t.Fatal(err)
	}
	gaps := func(k policyKube, pushed ...map[string]any) ([]DetailGap, error) {
		r := newRig(t, detail("shop", "payments"), func(c *Config, d *Deps) {
			c.PolicyCM, d.Kube = "kube-system/audit-policy", k
			d.PolicyDetail = func(raw []byte, nss []string) ([]string, error) {
				p, err := auditpolicy.Parse(raw)
				if err != nil {
					return nil, err
				}
				return auditpolicy.Undetailed(p, nss), nil
			}
		})
		r.push(pushed...)
		r.drain()
		return r.c.DetailGaps(context.Background(), t0)
	}
	if got, err := gaps(policyKube{policy: string(policy)}); err != nil || !reflect.DeepEqual(got, []DetailGap{{Namespace: "payments", Mirror: true}}) {
		t.Errorf("%+v %v", got, err)
	}
	write := metaEv(human, "patch", "deployments", "shop", "web", nil)
	if got, err := gaps(policyKube{policy: string(policy)}, write); err != nil || !reflect.DeepEqual(got, []DetailGap{{Namespace: "payments", Mirror: true}, {Namespace: "shop", LastWrite: t0}}) {
		t.Errorf("%+v %v", got, err)
	}
	for _, k := range []policyKube{{err: errBoom}, {policy: "kind: Nope"}, {}} {
		if got, err := gaps(k, write); err == nil || !reflect.DeepEqual(got, []DetailGap{{Namespace: "shop", LastWrite: t0}}) {
			t.Errorf("%+v: %+v %v", k, got, err)
		}
	}
}
