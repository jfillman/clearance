package gate_test

// Gate enforcement: what a registration refuses, what a re-registration keeps, how a saved plan's id is formed, when a
// holding change lapses, that a store failure refuses (never lets a change through), and two registrations racing for
// one change. Each test asserts an outcome the gate must hold, on the memory store.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/store"
)

// held is a tier-2 body that holds for one owner approval (CI pending).
func held(over map[string]any) map[string]any {
	b := map[string]any{"objects": imageBump, "checks": map[string]any{"ci": "pending", "provenance": "not-agent", "render": "ok"}}
	for k, v := range over {
		b[k] = v
	}
	return change(b)
}

func nothingWritten(t *testing.T, f *fixture) {
	t.Helper()
	if n := len(f.records(t, "")); n != 0 {
		t.Fatalf("a refused registration left %d records", n)
	}
	holding, err := f.st.ChangesHolding(f.ctx)
	if err != nil || len(holding) != 0 {
		t.Fatalf("a refused registration left holding changes: %v %v", holding, err)
	}
	cleared, err := f.st.ChangesCleared(f.ctx, "gate-api", "prod")
	if err != nil || len(cleared) != 0 {
		t.Fatalf("a refused registration left cleared changes: %v %v", cleared, err)
	}
}

func TestMalformedAndInconsistentRegistrationsAreRefusedAndLeaveNothing(t *testing.T) {
	cases := map[string]struct {
		body any
		who  string
		rule string // "" = a *gate.BadChange
	}{
		"not an object":          {[]any{"x"}, "ci", ""},
		"nil body":               {nil, "ci", ""},
		"unknown key":            {change(map[string]any{"bogus": "x"}), "ci", ""},
		"no head":                {change(map[string]any{"head": nil}), "ci", ""},
		"short head":             {change(map[string]any{"head": "abc"}), "ci", ""},
		"no repo":                {change(map[string]any{"repo": nil}), "ci", ""},
		"pr not a number":        {change(map[string]any{"pr": "seven"}), "ci", ""},
		"protected opted out":    {change(map[string]any{"protected": false}), "ci", "DG-PROTECTED"},
		"another app's verifier": {change(map[string]any{"app": "other-api"}), "ci", "DG-VERIFIER-APP"},
		"a placeholder tree":     {change(map[string]any{"treeDigest": strings.Repeat("0", 64)}), "ci", "DG-UNBOUND"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newGate(t)
			f.svc.Config.UnboundTree = gate.UnboundRefuse
			c, err := f.svc.Register(f.ctx, principals[tc.who], tc.body)
			if err == nil || c != nil {
				t.Fatalf("registered: %+v", c)
			}
			if tc.rule == "" {
				var bc *gate.BadChange
				if !errors.As(err, &bc) {
					t.Fatalf("want BadChange, got %T %v", err, err)
				}
			} else if got, _ := ruleOf(err); got != tc.rule {
				t.Fatalf("rule %q (%v), want %s", got, err, tc.rule)
			}
			nothingWritten(t, f)
		})
	}
}

func TestAWorkflowTokenRegistersItsOwnRepositoryOnly(t *testing.T) {
	f := newGate(t)
	p := principals["ci"]
	p.Claims = map[string]any{"repository": "example-org/some-other-repo"}
	if _, err := f.svc.Register(f.ctx, p, change(nil)); ruleName(err) != "DG-REPO" {
		t.Fatal(err)
	}
	nothingWritten(t, f)
	p.Claims = map[string]any{"repository": "example-org/Gate-API"} // the claim's case is not the repo's
	if c, err := f.svc.Register(f.ctx, p, change(map[string]any{"repo": "example-org/gate-api"})); err != nil || c.Repo != "example-org/gate-api" {
		t.Fatal(c, err)
	}
}

// A decided change is returned as it stands: a re-registration with other checks, another owner or the same head's
// better CI neither reopens a denial nor revokes a clearance, and does not write a second decision.
func TestReRegisteringADecidedChangeKeepsItsOwnerAndDecision(t *testing.T) {
	f := newGate(t)
	denied := f.register(t, "ci", held(nil))
	if denied.State != gate.StateHolding {
		t.Fatal(denied.State)
	}
	if _, err := f.svc.Deny(f.ctx, principals["erin"], denied.ID, "not today", ""); err != nil {
		t.Fatal(err)
	}
	// CI now passes and the verifier names another owner: the denial stands
	again := f.register(t, "ci", change(map[string]any{"objects": imageBump, "owner": "group:default/other-team"}))
	if again.ID != denied.ID || again.State != gate.StateDenied || again.Owner != owner {
		t.Fatalf("a denied change came back as %s owner %s", again.State, again.Owner)
	}
	if got := f.get(t, denied.ID); got.State != gate.StateDenied || got.Owner != owner || got.DenyReason == nil || *got.DenyReason != "not today" {
		t.Fatalf("stored: %s %s %v", got.State, got.Owner, got.DenyReason)
	}
	if n := len(f.records(t, "deploy.clear")); n != 0 {
		t.Fatalf("a re-registration of a denied change wrote %d clear records", n)
	}

	// a cleared change stays cleared when the same head is re-registered with failing CI, and is not re-issued
	g := newGate(t)
	cleared := g.register(t, "ci", change(map[string]any{"objects": imageBump}))
	if cleared.State != gate.StateCleared {
		t.Fatal(cleared.State)
	}
	before := len(g.records(t, ""))
	failing := g.register(t, "ci", change(map[string]any{"objects": imageBump, "checks": map[string]any{"ci": "fail", "provenance": "not-agent", "render": "ok"}}))
	if failing.ID != cleared.ID || failing.State != gate.StateCleared || failing.ClearedBy == nil || *failing.ClearedBy != "policy" {
		t.Fatalf("%+v", failing)
	}
	if after := len(g.records(t, "")); after != before {
		t.Fatalf("re-registering a cleared change wrote %d records", after-before)
	}
}

// New people join a decided change (grow-only) and the join is recorded; the decision is untouched.
func TestReRegisteringADecidedChangeAddsNewPeopleOnly(t *testing.T) {
	f := newSrcGate(t)
	first := f.register(t, "ci", change(map[string]any{"objects": replicas, "source": src([]string{"dev"}, []string{"lead"}, "dana")}))
	if _, err := f.svc.Clear(f.ctx, person("erin"), first.ID, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.get(t, first.ID); got.State != gate.StateCleared {
		t.Fatal(got.State)
	}
	out := f.register(t, "ci", change(map[string]any{"objects": replicas, "proposer": "user:zed", "source": src([]string{"dev", "newbie"}, []string{"lead"}, "dana")}))
	if out.State != gate.StateCleared || out.Proposer != "user:dana" {
		t.Fatal(out.State, out.Proposer)
	}
	stored := f.get(t, first.ID)
	if names(stored.Source.Authors) != "dev,newbie" || len(stored.AlsoBehind) != 1 || stored.AlsoBehind[0] != (gate.Behind{Role: "proposer", Person: "user:zed"}) {
		t.Fatalf("authors %v also %v", stored.Source.Authors, stored.AlsoBehind)
	}
	notes := f.records(t, "deploy.people")
	if len(notes) != 1 || !strings.Contains(notes[0]["result"].(string), "added") || !strings.Contains(notes[0]["result"].(string), "newbie") {
		t.Fatalf("the join is not recorded: %v", notes)
	}
	// a second identical re-registration adds nothing and records nothing
	f.register(t, "ci", change(map[string]any{"objects": replicas, "proposer": "user:zed", "source": src([]string{"dev", "newbie"}, []string{"lead"}, "dana")}))
	if n := len(f.records(t, "deploy.people")); n != 1 {
		t.Fatalf("an identical re-registration wrote %d people records", n)
	}
	if got := f.get(t, first.ID); len(got.Approvals) != 1 {
		t.Fatalf("approvals changed: %d", len(got.Approvals))
	}
}

// A saved plan is one change per repository, workspace and plan, whatever head, PR or job registers it (G-TF-2).
func TestAPlanChangeIDIsStableAcrossHeadsAndPRs(t *testing.T) {
	id := func(subject, over map[string]any) string {
		req, err := gate.ParseRequest(tfChange(subject, over))
		if err != nil {
			t.Fatal(err)
		}
		return req.ID()
	}
	r := res("aws_instance.a", "aws_instance", update, "/instance_type")
	base := id(plan(nil, r), nil)
	if !strings.HasPrefix(base, "ch-") || len(base) != 3+16 {
		t.Fatal(base)
	}
	if got := id(plan(nil, r), map[string]any{"head": strings.Repeat("c", 40), "pr": 99}); got != base {
		t.Errorf("another head and PR: %s, want %s", got, base)
	}
	for name, other := range map[string]string{
		"another workspace name": id(plan(map[string]any{"workspace": map[string]any{"backend": "s3", "key": "network/lab/terraform.tfstate", "name": "blue"}}, r), nil),
		"another state key":      id(plan(map[string]any{"workspace": map[string]any{"backend": "s3", "key": "other/terraform.tfstate", "name": "default"}}, r), nil),
		"another backend":        id(plan(map[string]any{"workspace": map[string]any{"backend": "gcs", "key": "network/lab/terraform.tfstate", "name": "default"}}, r), nil),
		"another plan":           id(plan(map[string]any{"planDigest": "sha256:" + canon.SHA256Hex([]byte("another plan"))}, r), nil),
		"another repository":     id(plan(nil, r), map[string]any{"repo": "example-org/other-infra"}),
	} {
		if other == base {
			t.Errorf("%s shares the id %s", name, base)
		}
	}
	// the id is stored under that key: a second head's registration finds the first change, not a new one
	f := newGate(t)
	one := f.register(t, "ci", tfChange(plan(nil, r), map[string]any{"app": "gate-api", "env": "prod", "cluster": nil}))
	two := f.register(t, "ci", tfChange(plan(nil, r), map[string]any{"app": "gate-api", "env": "prod", "cluster": nil, "head": strings.Repeat("c", 40), "pr": 99}))
	if one.ID != two.ID || one.ID != base {
		t.Fatal(one.ID, two.ID)
	}
}

// A manifest change's id does depend on the head: two heads of one PR are two changes.
func TestAManifestChangeIDFollowsThePRAndHead(t *testing.T) {
	id := func(over map[string]any) string {
		req, err := gate.ParseRequest(change(over))
		if err != nil {
			t.Fatal(err)
		}
		return req.ID()
	}
	base := id(nil)
	if id(map[string]any{"pr": json.Number("8")}) == base || id(map[string]any{"head": strings.Repeat("e", 40)}) == base || id(map[string]any{"repo": "example-org/other"}) == base {
		t.Fatal("a different PR, head or repo shares the id")
	}
	if id(map[string]any{"base": strings.Repeat("e", 40), "proposer": "user:zed", "owner": "group:x/y"}) != base {
		t.Fatal("fields outside repo, PR, head, app, env and cluster moved the id")
	}
}

// A holding change lapses at exactly its TTL, not before; expiry is recorded, and a clear after it is refused.
func TestAHoldingChangeExpiresAtItsTTLAndCannotBeClearedAfter(t *testing.T) {
	f := newGate(t)
	c := f.register(t, "ci", held(nil))
	ttl := c.ExpiresAt.Time.Sub(c.CreatedAt.Time)
	if ttl != 7*24*time.Hour {
		t.Fatal(ttl)
	}
	f.clock.advance(ttl - time.Microsecond)
	if ids, err := f.svc.Expire(f.ctx); err != nil || len(ids) != 0 {
		t.Fatalf("expired early: %v %v", ids, err)
	}
	if f.get(t, c.ID).State != gate.StateHolding {
		t.Fatal("not holding before the TTL")
	}
	f.clock.advance(time.Microsecond)
	ids, err := f.svc.Expire(f.ctx)
	if err != nil || len(ids) != 1 || ids[0] != c.ID {
		t.Fatalf("%v %v", ids, err)
	}
	if got := f.get(t, c.ID); got.State != gate.StateExpired || got.DecidedAt == nil {
		t.Fatalf("%s", got.State)
	}
	if n := len(f.records(t, "deploy.expire")); n != 1 {
		t.Fatalf("%d expire records", n)
	}
	// nothing clears an expired change, and a second sweep finds nothing
	if _, err := f.svc.Clear(f.ctx, principals["erin"], c.ID, ""); ruleName(err) != "DG-STATE" {
		t.Fatal(err)
	}
	if ids, _ := f.svc.Expire(f.ctx); len(ids) != 0 {
		t.Fatal(ids)
	}
	// the same head registered again does not reopen it
	if again := f.register(t, "ci", held(nil)); again.State != gate.StateExpired {
		t.Fatalf("a re-registration reopened the expired change: %s", again.State)
	}
}

// A clear that arrives after the TTL but before the sweep refuses and records the expiry in the same step.
func TestAClearAfterTheTTLExpiresTheChangeInsteadOfClearingIt(t *testing.T) {
	f := newGate(t)
	c := f.register(t, "ci", held(nil))
	f.clock.advance(8 * 24 * time.Hour)
	if _, err := f.svc.Clear(f.ctx, principals["erin"], c.ID, ""); ruleName(err) != "DG-STATE" {
		t.Fatal(err)
	}
	got := f.get(t, c.ID)
	if got.State != gate.StateExpired || len(got.Approvals) != 0 || got.ClearedBy != nil {
		t.Fatalf("%s approvals %d", got.State, len(got.Approvals))
	}
	if len(f.records(t, "deploy.expire")) != 1 || len(f.records(t, "deploy.clear")) != 0 {
		t.Fatal("the expiry is not the only decision recorded")
	}
	if _, err := f.svc.Deny(f.ctx, principals["erin"], c.ID, "late", ""); ruleName(err) != "DG-STATE" {
		t.Fatal(err)
	}
}

func TestExpireDoesNotTouchDecidedChangesOrAnOffGate(t *testing.T) {
	f := newGate(t)
	cleared := f.register(t, "ci", change(map[string]any{"objects": imageBump}))
	f.clock.advance(60 * 24 * time.Hour)
	if ids, err := f.svc.Expire(f.ctx); err != nil || len(ids) != 0 {
		t.Fatal(ids, err)
	}
	if f.get(t, cleared.ID).State != gate.StateCleared {
		t.Fatal("a cleared change was expired")
	}
	off := gate.NewService(gate.Config{Off: true}, f.st, f.clock.now)
	if ids, err := off.Expire(f.ctx); err != nil || ids != nil {
		t.Fatal(ids, err)
	}
	if _, err := off.Clear(f.ctx, principals["erin"], cleared.ID, ""); ruleName(err) != "DG-OFF" {
		t.Fatal(err)
	}
	if _, err := off.Deny(f.ctx, principals["erin"], cleared.ID, "x", ""); ruleName(err) != "DG-OFF" {
		t.Fatal(err)
	}
}

func TestClearAndDenyRefuseUnknownChangesAndBadReasons(t *testing.T) {
	f := newGate(t)
	if _, err := f.svc.Clear(f.ctx, principals["erin"], "ch-0000000000000000", ""); ruleName(err) != "DG-UNKNOWN" {
		t.Fatal(err)
	}
	if _, err := f.svc.Deny(f.ctx, principals["erin"], "ch-0000000000000000", "x", ""); ruleName(err) != "DG-UNKNOWN" {
		t.Fatal(err)
	}
	c := f.register(t, "ci", held(nil))
	for name, reason := range map[string]any{"empty": "", "blank": "   ", "not text": 7, "nil": nil} {
		if _, err := f.svc.Deny(f.ctx, principals["erin"], c.ID, reason, ""); err == nil {
			t.Errorf("%s reason denied the change", name)
		}
	}
	if f.get(t, c.ID).State != gate.StateHolding {
		t.Fatal("a refused denial moved the change")
	}
	// someone outside the groups may not deny, and an automation principal may not clear
	if _, err := f.svc.Deny(f.ctx, principals["sam"], c.ID, "no", ""); ruleName(err) != "DG-FORBIDDEN" {
		t.Fatal(err)
	}
	if _, err := f.svc.Clear(f.ctx, principals["ci"], c.ID, ""); err == nil {
		t.Fatal("a service account cleared a change")
	}
	if got := f.get(t, c.ID); got.State != gate.StateHolding || len(got.Approvals) != 0 {
		t.Fatalf("%s %d", got.State, len(got.Approvals))
	}
}

// -- a store that fails ---------------------------------------------------------------------------------------------

var errDisk = errors.New("disk on fire")

// failStore wraps a store: each failure switch makes that operation fail inside the transaction.
type failStore struct {
	store.Store
	putChange, appendRec, readPR, atomic bool
}

func (s *failStore) Atomic(ctx context.Context, fn func(tx store.Tx) error) error {
	if s.atomic {
		return errDisk
	}
	return s.Store.Atomic(ctx, func(tx store.Tx) error { return fn(&failTx{Tx: tx, s: s}) })
}

type failTx struct {
	store.Tx
	s *failStore
}

func (t *failTx) PutChange(ctx context.Context, c store.Change) error {
	if t.s.putChange {
		return errDisk
	}
	return t.Tx.PutChange(ctx, c)
}

func (t *failTx) Append(ctx context.Context, ev store.Event, w evidence.Writer) (store.Record, error) {
	if t.s.appendRec {
		return nil, errDisk
	}
	return t.Tx.Append(ctx, ev, w)
}

func (t *failTx) ChangesForPR(ctx context.Context, repo string, pr int) ([]store.Change, error) {
	if t.s.readPR {
		return nil, errDisk
	}
	return t.Tx.ChangesForPR(ctx, repo, pr)
}

func failGate(t *testing.T) (*fixture, *failStore) {
	f := newGate(t)
	fl := &failStore{Store: f.st}
	svc := gate.NewService(gate.Config{Verifiers: []string{"app-*-cicd/pipeline-runner"}, Delegates: []string{tower}, Admins: []string{"user:root"}}, fl, f.clock.now)
	svc.Owners, svc.Directory, svc.Tools, svc.Parse = owners{}, groups{}, f.svc.Tools, f.svc.Parse
	f.svc = svc
	return f, fl
}

func TestAStoreFailureRefusesTheRegistrationAndLeavesNothing(t *testing.T) {
	for name, set := range map[string]func(*failStore){
		"the change cannot be written":     func(s *failStore) { s.putChange = true },
		"the record cannot be appended":    func(s *failStore) { s.appendRec = true },
		"the pull request cannot be read":  func(s *failStore) { s.readPR = true },
		"the transaction cannot be opened": func(s *failStore) { s.atomic = true },
	} {
		for kind, body := range map[string]map[string]any{"a change that would clear": change(map[string]any{"objects": imageBump}), "a change that would hold": held(nil)} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				f, fl := failGate(t)
				set(fl)
				c, err := f.svc.Register(f.ctx, principals["ci"], body)
				if err == nil || c != nil {
					t.Fatalf("registered despite the failure: %+v", c)
				}
				if !errors.Is(err, errDisk) {
					t.Fatalf("the cause is lost: %v", err)
				}
				nothingWritten(t, f)
			})
		}
	}
}

// A cleared decision whose write fails is not a clearance: the change stays holding, with no approval and no token.
func TestAStoreFailureDuringAClearLeavesTheChangeHolding(t *testing.T) {
	for name, set := range map[string]func(*failStore){
		"change":      func(s *failStore) { s.putChange = true },
		"record":      func(s *failStore) { s.appendRec = true },
		"transaction": func(s *failStore) { s.atomic = true },
	} {
		t.Run(name, func(t *testing.T) {
			f, fl := failGate(t)
			c := f.register(t, "ci", held(nil))
			set(fl)
			if _, err := f.svc.Clear(f.ctx, principals["erin"], c.ID, ""); !errors.Is(err, errDisk) {
				t.Fatalf("a clear on a failing store: %v", err)
			}
			if _, err := f.svc.Deny(f.ctx, principals["erin"], c.ID, "no", ""); !errors.Is(err, errDisk) {
				t.Fatalf("a denial on a failing store: %v", err)
			}
			got := f.get(t, c.ID)
			if got.State != gate.StateHolding || len(got.Approvals) != 0 || got.ClearedBy != nil {
				t.Fatalf("%s approvals %d", got.State, len(got.Approvals))
			}
		})
	}
}

func TestAStoreFailureDuringExpiryKeepsTheChangeHolding(t *testing.T) {
	f, fl := failGate(t)
	c := f.register(t, "ci", held(nil))
	f.clock.advance(8 * 24 * time.Hour)
	fl.putChange = true
	if _, err := f.svc.Expire(f.ctx); !errors.Is(err, errDisk) {
		t.Fatal(err)
	}
	if f.get(t, c.ID).State != gate.StateHolding || len(f.records(t, "deploy.expire")) != 0 {
		t.Fatal("a failed expiry left a half decision")
	}
	fl.putChange = false
	if ids, err := f.svc.Expire(f.ctx); err != nil || len(ids) != 1 {
		t.Fatal(ids, err)
	}
}

// -- two registrations of one change --------------------------------------------------------------------------------

func TestConcurrentRegistrationsOfOneChangeMakeOneChange(t *testing.T) {
	for name, body := range map[string]func() map[string]any{
		"clearing": func() map[string]any { return change(map[string]any{"objects": imageBump}) },
		"holding":  func() map[string]any { return held(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newGate(t)
			const n = 12
			out := make([]*gate.Change, n)
			errs := make([]error, n)
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := 0; i < n; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-start
					out[i], errs[i] = f.svc.Register(f.ctx, principals["ci"], body())
				}(i)
			}
			close(start)
			wg.Wait()
			want := out[0]
			for i := range out {
				if errs[i] != nil || out[i] == nil {
					t.Fatalf("registration %d: %v", i, errs[i])
				}
				if out[i].ID != want.ID || out[i].State != want.State {
					t.Fatalf("registrations disagree: %s/%s vs %s/%s", out[i].ID, out[i].State, want.ID, want.State)
				}
			}
			if got := len(f.records(t, "deploy.request")); got != 1 {
				t.Fatalf("%d requests recorded for one change", got)
			}
			if got := len(f.records(t, "deploy.clear")); (name == "clearing") != (got == 1) || got > 1 {
				t.Fatalf("%d clear records", got)
			}
			rows, err := f.st.ChangesForHead(f.ctx, change(nil)["repo"].(string), head)
			if err != nil || len(rows) != 1 {
				t.Fatalf("%d changes stored: %v", len(rows), err)
			}
		})
	}
}

// Two heads of one pull request racing: whichever order they land in, exactly one is live and the other is superseded,
// never two holding or two cleared.
func TestConcurrentHeadsOfOnePRLeaveOneLiveChange(t *testing.T) {
	for round := 0; round < 5; round++ {
		f := newGate(t)
		heads := []string{head, strings.Repeat("c", 40), strings.Repeat("d", 40)}
		var wg sync.WaitGroup
		for _, h := range heads {
			wg.Add(1)
			go func(h string) {
				defer wg.Done()
				if _, err := f.svc.Register(f.ctx, principals["ci"], held(map[string]any{"head": h})); err != nil {
					t.Error(err)
				}
			}(h)
		}
		wg.Wait()
		rows, err := f.st.ChangesForPR(f.ctx, change(nil)["repo"].(string), 7)
		if err != nil || len(rows) != len(heads) {
			t.Fatalf("%d changes: %v", len(rows), err)
		}
		live := 0
		for _, r := range rows {
			if r.State == gate.StateHolding {
				live++
			} else if r.State != gate.StateSuperseded {
				t.Fatalf("a head is %s", r.State)
			}
		}
		if live != 1 {
			t.Fatalf("round %d: %d heads of one PR are live", round, live)
		}
	}
}

// Two people clearing at once: the requirement counts each approval once, and one clearance is recorded.
func TestConcurrentClearsIssueOneToken(t *testing.T) {
	f := newGate(t)
	c := f.register(t, "ci", held(nil))
	var wg sync.WaitGroup
	results := make([]error, 6)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, results[i] = f.svc.Clear(f.ctx, authn.Principal{ID: "user:erin", Kind: authn.KindPerson}, c.ID, "")
		}(i)
	}
	wg.Wait()
	got := f.get(t, c.ID)
	if got.State != gate.StateCleared || len(got.Approvals) != 1 {
		t.Fatalf("%s with %d approvals (%v)", got.State, len(got.Approvals), results)
	}
	if n := len(f.records(t, "deploy.clear")); n != 1 {
		t.Fatalf("%d clear records", n)
	}
}

// A verifier that sends no check, or one the gate does not know, never gets a change cleared: each missing or unrecognised
// verdict is a reason, and the change holds for people.
func TestMissingOrUnrecognisedChecksNeverClear(t *testing.T) {
	for name, checks := range map[string]map[string]any{
		"none":               {},
		"an unknown verdict": {"ci": "maybe", "provenance": "not-agent", "render": "ok"},
		"all unknown":        {"ci": "pass", "provenance": "bogus", "render": "zzz"},
		"ci only":            {"ci": "pass"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGate(t)
			c := f.register(t, "ci", change(map[string]any{"objects": imageBump, "checks": checks}))
			if c.State != gate.StateHolding || c.ClearedBy != nil || c.Tier < 2 {
				t.Fatalf("%s tier %d", c.State, c.Tier)
			}
			if len(f.records(t, "deploy.clear")) != 0 {
				t.Fatal("a clear was recorded")
			}
		})
	}
}
