package gate

// Tests against `clearance core --memory` (SDK-3 Done when 1): each owned behaviour end to end, through a proxy that
// can take the core down, slow it or point at another core.

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/sdk/gate/internal/coretest"
)

type testGate struct {
	d       Description
	p       Provenance
	applied atomic.Int32
	grant   Grant
}

func (g *testGate) Describe(context.Context) (Description, error)  { return g.d, nil }
func (g *testGate) Provenance(context.Context) (Provenance, error) { return g.p, nil }
func (g *testGate) Apply(_ context.Context, gr Grant) error {
	g.applied.Add(1)
	g.grant = gr
	return nil
}

// tree is a manifest-tree change of one Deployment on head; ci is the CI check's state (pass clears a tier 1 change
// by policy, pending holds it).
func tree(head, ci string) *testGate {
	return &testGate{
		d: Description{
			Subject: Subject{Kind: KindManifestTree, Version: 1, RootFn: RootTree1, Root: strings.Repeat("c", 63) + head[:1]},
			Target:  Target{Scope: "workload", Environment: "prod", App: "shop"},
			Items: []Item{{Type: "apps/v1/Deployment", ID: "shop-prod/shop", Op: OpUpdate,
				Fields: []string{"/spec/template/spec/containers/0/image"},
				Attrs:  map[string]any{"images": []any{"registry.example/shop@sha256:" + strings.Repeat("e", 64)}},
				Hash:   strings.Repeat("d", 64)}},
			Source:      Source{Repo: "example/shop", Commit: head, Base: strings.Repeat("b", 40), PR: 7},
			DescribedBy: DescribedBy{Provider: coretest.Provider, Version: "1.0.0"},
		},
		p: Provenance{Proposer: "user:dana", ProposerKind: "person",
			Checks: map[string]string{"ci": ci, "provenance": "not-agent", "render": "ok", "admission": "pass"}},
	}
}

func head(c byte) string { return strings.Repeat(string(c), 40) }

// runner is a Runner on url with a fast outage policy (short breaker cooldown) and an outbox in dir ("" makes one).
func runner(t *testing.T, url, dir string, outage map[int]OutageAction) *Runner {
	t.Helper()
	if dir == "" {
		dir = t.TempDir()
	}
	r, err := New(Config{
		Core: ClientOptions{BaseURL: url, Token: client.StaticToken(coretest.Principal), Provider: coretest.Provider,
			Timeout: 2 * time.Second, BreakerCooldown: 200 * time.Millisecond},
		OutboxDir: dir,
		Outage:    outage,
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// direct is a client straight to a core, as the given principal.
func direct(t *testing.T, url, principal string) *client.Client {
	t.Helper()
	c, err := client.New(client.Options{BaseURL: url, Token: client.StaticToken(principal), Provider: coretest.Provider,
		Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func ctxFor(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func pendingReports(t *testing.T, r *Runner) []string {
	t.Helper()
	n, err := r.box.pending()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A tier 1 change with green checks is cleared by policy: Run registers it, verifies its token against the core's
// keys, and applies it with the verified claims.
func TestRunClearsVerifiesAndApplies(t *testing.T) {
	core := coretest.Start(t, "", nil)
	r := runner(t, core.URL, "", nil)
	g := tree(head('a'), "pass")
	res, err := r.Run(ctxFor(t, 30*time.Second), g)
	if err != nil {
		t.Fatal(err)
	}
	if res.State != "cleared" || !res.Proceed || !res.Applied || g.applied.Load() != 1 {
		t.Fatalf("%+v", res)
	}
	c := g.grant.Claims
	if c == nil || c.Subject != res.Change.ID || c.Subjects.Commit != head('a') || c.Target.App != "shop" || g.grant.Degraded {
		t.Fatalf("grant %+v", g.grant)
	}
	// The token is bound to what was described: another commit's description does not verify against it.
	other := tree(head('a'), "pass").d
	other.Source.Commit = head('f')
	if _, err := r.VerifyToken(context.Background(), res.Change.ID, &other, g.grant.Token); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("another commit: %v", err)
	}
	// ... nor with a nonce other than the live one.
	tv := *g.grant.Token
	tv.Nonce = "not-the-live-nonce"
	d := tree(head('a'), "pass").d
	if _, err := r.VerifyToken(context.Background(), res.Change.ID, &d, &tv); !errors.Is(err, ErrReplay) {
		t.Fatalf("another nonce: %v", err)
	}
}

// A pushed merge commit whose tree was cleared on its pull request: Run answers with that change, grants it on its token,
// which names the pull request's head, and the core attaches the outcome to it although the outcome names the merge
// commit.
func TestAMergeCommitIsGrantedAndItsOutcomeAttached(t *testing.T) {
	core := coretest.Start(t, "", nil)
	r := runner(t, core.URL, "", nil)
	ctx := ctxFor(t, 30*time.Second)
	onPR, err := r.Run(ctx, tree(head('a'), "pass"))
	if err != nil || !onPR.Proceed {
		t.Fatalf("on the pull request: %+v %v", onPR, err)
	}
	merged := tree(head('a'), "pass")
	merged.d.Source.Commit, merged.d.Source.PR = head('f'), 0
	res, err := r.Run(ctx, merged)
	if err != nil || !res.Applied || res.Change.ID != onPR.Change.ID || merged.grant.Claims.Subjects.Commit != head('a') {
		t.Fatalf("the merge commit: %+v grant %+v: %v", res, merged.grant, err)
	}
	if err := r.Outcome(ctx, OutcomeReport{ChangeID: res.Change.ID, Description: &merged.d, Applied: true}); err != nil {
		t.Fatal(err)
	}
	if n := pendingReports(t, r); len(n) != 0 {
		t.Fatalf("the outcome is not recorded: %v", n)
	}
	a, err := r.Clearance(ctx, res.Change.ID)
	if err != nil || a.Outcome == nil || !a.Outcome.Applied || !a.Outcome.Matched {
		t.Fatalf("the change's outcome: %+v %v", a, err)
	}
	recs := devRecords(t, core.URL, "deploy.outcome")
	if len(recs) != 1 || recs[0]["unattached"] != nil {
		t.Fatalf("outcome records %v", recs)
	}
}

// A slow core: a wait whose answers never arrive in time resumes and never invents a decision. When the caller's
// context ends first the result is ErrNoDecision and the change is still holding in the core; once the core answers
// again the wait resumes and returns what the core decided.
func TestSlowCoreWaitResumesAndInventsNothing(t *testing.T) {
	core := coretest.Start(t, "", nil)
	proxy := coretest.NewProxy(t, core.URL)
	proxy.SlowFor = 300 * time.Millisecond
	r := runner(t, proxy.URL, "", nil)
	g := tree(head('b'), "pending")
	ch, err := r.Register(ctxFor(t, 10*time.Second), &g.d, g.p)
	if err != nil {
		t.Fatal(err)
	}
	if ch.State != "holding" {
		t.Fatalf("%+v", ch)
	}
	proxy.Set(coretest.Slow)
	before := proxy.Seen()
	if _, err := r.Wait(ctxFor(t, 2*time.Second), ch.ID); !errors.Is(err, ErrNoDecision) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slow wait: %v", err)
	}
	if proxy.Seen()-before < 2 {
		t.Fatalf("the wait did not resume: %d attempts", proxy.Seen()-before)
	}
	if a, err := direct(t, core.URL, coretest.Principal).Clearance(context.Background(), ch.ID); err != nil || a.State != "holding" {
		t.Fatalf("the core's state: %+v %v", a, err)
	}
	// Still slow while the change is cleared (re-registered with green checks); the wait outlasts the slow spell.
	done := make(chan struct{})
	var ans *ClearanceAnswer
	var werr error
	go func() {
		defer close(done)
		ans, werr = r.Wait(ctxFor(t, 30*time.Second), ch.ID)
	}()
	time.Sleep(700 * time.Millisecond)
	green := tree(head('b'), "pass")
	req, err := changeRequest(&green.d, green.p)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := direct(t, core.URL, coretest.Principal).RegisterChange(context.Background(), req); err != nil || c.ID != ch.ID || c.State != "cleared" {
		t.Fatalf("re-register: %+v %v", c, err)
	}
	time.Sleep(300 * time.Millisecond)
	proxy.Set(coretest.Up)
	<-done
	if werr != nil || ans.State != "cleared" || ans.Token == nil {
		t.Fatalf("resumed wait: %+v %v", ans, werr)
	}
}

// A core outage. With the tier unknown (the core is down at registration) the change is held: nothing is applied,
// Run ends with ErrNoDecision, and a deploy.degraded deny waits in the outbox. A tier 2 change holding when the core
// goes down is held the same way. A tier 1 change the core cleared, when the core goes down before the gate can read
// its token, is allowed by the baseline (allow-and-record): Run applies it as a degraded grant and queues a
// deploy.degraded allow; a gate configured to hold tier 1 holds it. Every report reaches the core, in order, once it
// is back.
func TestCoreOutage(t *testing.T) {
	core := coretest.Start(t, "", nil)
	proxy := coretest.NewProxy(t, core.URL)
	r := runner(t, proxy.URL, "", nil)

	// Unknown tier: held.
	proxy.Set(coretest.Down)
	g := tree(head('c'), "pass")
	res, err := r.Run(ctxFor(t, 1500*time.Millisecond), g)
	if !errors.Is(err, ErrNoDecision) || res != nil || g.applied.Load() != 0 {
		t.Fatalf("unknown tier: %+v %v", res, err)
	}
	if n := pendingReports(t, r); len(n) != 1 {
		t.Fatalf("outbox %v", n)
	}

	// Tier 2, holding, then the core goes down once the gate waits on it: held.
	proxy.Set(coretest.Up)
	g = tree(head('d'), "pending")
	proxy.Drop(func(r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/wait") {
			proxy.Set(coretest.Down)
			return true
		}
		return false
	})
	res, err = r.Run(ctxFor(t, 3*time.Second), g)
	if !errors.Is(err, ErrNoDecision) || res == nil || res.Proceed || res.Change.Tier != 2 || g.applied.Load() != 0 {
		t.Fatalf("tier 2: %+v %v", res, err)
	}

	// Tier 1, cleared, and the core unreachable for every read after the registration: allow-and-record.
	proxy.Drop(nil)
	proxy.Set(coretest.Up)
	proxy.Drop(func(r *http.Request) bool { return r.Method == http.MethodGet || r.URL.Path == "/v1/records" })
	g = tree(head('e'), "pass")
	res, err = r.Run(ctxFor(t, 10*time.Second), g)
	if err != nil || !res.Proceed || !res.Applied || !g.grant.Degraded || g.grant.Claims != nil || g.grant.Tier != 1 {
		t.Fatalf("allow-and-record: %+v %+v %v", res, g.grant, err)
	}
	// The first deny was sent when the core answered again (at the tier 2 run's start); the tier 2 deny and the allow
	// wait: the core was unreachable after each.
	if n := pendingReports(t, r); len(n) != 2 {
		t.Fatalf("outbox %v", n)
	}

	// The same, with the gate holding tier 1: nothing lands.
	strict := runner(t, proxy.URL, "", map[int]OutageAction{1: OutageHold})
	g = tree(head('f'), "pass")
	res, err = strict.Run(ctxFor(t, 2*time.Second), g)
	if !errors.Is(err, ErrNoDecision) || res.Proceed || g.applied.Load() != 0 {
		t.Fatalf("configured hold: %+v %v", res, err)
	}

	// Back up: the reports are recorded, in order, and the outbox is empty.
	proxy.Drop(nil)
	for _, x := range []*Runner{r, strict} {
		flushed(t, x) // its breaker may still be open from the outage: a flush that waits is tried again
		if n := pendingReports(t, x); len(n) != 0 {
			t.Fatalf("outbox %v", n)
		}
	}
	recs := devRecords(t, core.URL, "deploy.degraded")
	var got []string
	for _, rec := range recs {
		got = append(got, rec["decision"].(string))
	}
	if strings.Join(got, ",") != "deny,deny,allow,deny" {
		t.Fatalf("records %v", recs)
	}
	for _, rec := range recs {
		if op, _ := rec["outage_policy"].(map[string]any); op["conforms"] != true {
			t.Fatalf("a report does not conform to the outage policy: %v", rec)
		}
	}
}

// A one-shot job: the core cannot be read after the registration, so the change lands under allow-and-record, and the
// core takes reports again by the time the gate is done. Run sends the deploy.degraded report before it returns, so
// a job whose outbox does not outlive it still records it.
func TestRunSendsItsDegradedReportBeforeItReturns(t *testing.T) {
	core := coretest.Start(t, "", nil)
	proxy := coretest.NewProxy(t, core.URL)
	r := runner(t, proxy.URL, "", nil)
	proxy.Drop(func(r *http.Request) bool { return r.Method == http.MethodGet })
	g := tree(head('b'), "pass")
	res, err := r.Run(ctxFor(t, 10*time.Second), g)
	if err != nil || !res.Applied || !g.grant.Degraded {
		t.Fatalf("allow-and-record: %+v %v", res, err)
	}
	if n := pendingReports(t, r); len(n) != 0 {
		t.Fatalf("outbox %v: Run returned with its report unsent", n)
	}
	recs := devRecords(t, core.URL, "deploy.degraded")
	if len(recs) != 1 || recs[0]["decision"] != "allow" {
		t.Fatalf("records %v", recs)
	}
}

// A JWKS rotation: the core restarts with a new signing key. The gate's cached key set does not hold the new key
// id, so it refetches once and verifies; a token signed with the retired key no longer verifies.
func TestJWKSRotation(t *testing.T) {
	first := coretest.Start(t, "", nil)
	proxy := coretest.NewProxy(t, first.URL)
	r := runner(t, proxy.URL, "", nil)
	g := tree(head('a'), "pass")
	res, err := r.Run(ctxFor(t, 30*time.Second), g)
	if err != nil || !res.Applied {
		t.Fatalf("%+v %v", res, err)
	}
	old, oldChange := g.grant.Token, res.Change.ID
	first.Stop()

	second := coretest.Start(t, "", nil)
	proxy.Point(second.URL)
	g2 := tree(head('a'), "pass")
	res, err = r.Run(ctxFor(t, 30*time.Second), g2)
	if err != nil || !res.Applied || g2.grant.Token.KeyID == old.KeyID {
		t.Fatalf("after rotation: %+v %v", res, err)
	}
	d := tree(head('a'), "pass").d
	if _, err := r.VerifyToken(context.Background(), oldChange, &d, old); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("a token of the retired key: %v", err)
	}
}

// An outbox replay after a restart: reports queued while the core is down survive the gate's process; a new Runner
// on the same directory sends them, in order, once, and a replay of one already recorded is not recorded twice.
func TestOutboxReplayAfterRestart(t *testing.T) {
	core := coretest.Start(t, "", nil)
	proxy := coretest.NewProxy(t, core.URL)
	dir := t.TempDir()
	r := runner(t, proxy.URL, dir, nil)
	proxy.Set(coretest.Down)
	rep := Report{Principal: "user:ops", Target: "apps/v1/Deployment/shop-prod/shop", Result: "applied without a grant",
		App: "shop", Destination: Destination{Cluster: "workload", Environment: "prod"}}
	ctx := ctxFor(t, 20*time.Second)
	if err := r.OutOfBand(ctx, rep, []ObjectRef{{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "shop-prod", Name: "shop"}}); err != nil {
		t.Fatal(err)
	}
	if err := r.Drift(ctx, rep, nil, []ObjectRef{{APIVersion: "v1", Kind: "ConfigMap", Namespace: "shop-prod", Name: "shop"}}); err != nil {
		t.Fatal(err)
	}
	if err := r.UntracedApply(ctx, rep, "user:mallory"); err != nil {
		t.Fatal(err)
	}
	names := pendingReports(t, r)
	if len(names) != 3 {
		t.Fatalf("outbox %v", names)
	}
	// Keep a copy of the first report to replay it again after it was recorded.
	first, err := os.ReadFile(filepath.Join(dir, names[0]))
	if err != nil {
		t.Fatal(err)
	}

	// The gate restarts (a new Runner on the same directory) and the core is back.
	proxy.Set(coretest.Up)
	r2 := runner(t, proxy.URL, dir, nil)
	flushed(t, r2)
	if n := pendingReports(t, r2); len(n) != 0 {
		t.Fatalf("outbox %v", n)
	}
	recs := devRecords(t, core.URL, "deploy.exception")
	var kinds []string
	for _, rec := range recs {
		kinds = append(kinds, rec["exception"].(map[string]any)["kind"].(string))
	}
	if strings.Join(kinds, ",") != "out-of-band,drift,untraced-apply" {
		t.Fatalf("recorded %v", kinds)
	}
	// A crash after the core recorded a report and before the file was removed replays it: the core de-duplicates.
	if err := os.WriteFile(filepath.Join(dir, names[0]), first, 0o600); err != nil {
		t.Fatal(err)
	}
	r3 := runner(t, proxy.URL, dir, nil)
	flushed(t, r3)
	if got := len(devRecords(t, core.URL, "deploy.exception")); got != 3 {
		t.Fatalf("a replay was recorded twice: %d", got)
	}
	// A new report after the restart is numbered after the old ones.
	if err := r3.UntracedApply(ctx, rep, "user:eve"); err != nil {
		t.Fatal(err)
	}
	if got := len(devRecords(t, core.URL, "deploy.exception")); got != 4 {
		t.Fatalf("records %d", got)
	}
}

// A report the core refuses for good is moved aside, not resent forever, and does not block the ones after it.
func TestOutboxRejectedReportMovesAside(t *testing.T) {
	core := coretest.Start(t, "", nil)
	r := runner(t, core.URL, "", nil)
	ctx := ctxFor(t, 10*time.Second)
	bad := Report{Principal: "user:ops", Target: "x", Result: "y", Destination: Destination{Cluster: "Not A Name", Environment: "prod"}}
	err := r.UntracedApply(ctx, bad, "user:mallory")
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 400 {
		t.Fatalf("%v", err)
	}
	if n := pendingReports(t, r); len(n) != 0 {
		t.Fatalf("outbox %v", n)
	}
	if ents, err := os.ReadDir(filepath.Join(r.box.dir, outboxRejected)); err != nil || len(ents) != 1 {
		t.Fatalf("rejected/: %v %v", ents, err)
	}
	good := bad
	good.Destination.Cluster = "workload"
	if err := r.UntracedApply(ctx, good, "user:mallory"); err != nil {
		t.Fatal(err)
	}
	// A refusal is the caller's only for its own report: one queued earlier that the core refuses now is not the
	// error of the report queued after it.
	proxy := coretest.NewProxy(t, core.URL)
	r2 := runner(t, proxy.URL, "", nil)
	proxy.Set(coretest.Down)
	if err := r2.UntracedApply(ctx, bad, "user:mallory"); err != nil {
		t.Fatalf("queued while down: %v", err)
	}
	proxy.Set(coretest.Up)
	time.Sleep(300 * time.Millisecond) // past the breaker's cooldown
	if err := r2.UntracedApply(ctx, good, "user:mallory"); err != nil {
		t.Fatalf("the good report got: %v", err)
	}
	if ents, err := os.ReadDir(filepath.Join(r2.box.dir, outboxRejected)); err != nil || len(ents) != 1 {
		t.Fatalf("rejected/: %v %v", ents, err)
	}
}

func devRecords(t *testing.T, base, tool string) []map[string]any {
	return coretest.Records(t, base, tool)
}

// flushed flushes r until the outbox is sent, for up to 10 s.
func flushed(t *testing.T, r *Runner) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := r.Flush(ctxFor(t, 5*time.Second))
		if err == nil {
			return
		}
		if !waiting(err) || time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
