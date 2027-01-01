package gate_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/kinds/kindstest"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/token"
)

// pushed registers the pushed commit digit, a second after the last one: cleared by policy for imageBump, held for secret.
func (f *fixture) pushed(t *testing.T, digit string, objects any) *gate.Change {
	t.Helper()
	f.clock.advance(time.Second)
	return f.register(t, "ci", change(map[string]any{"objects": objects, "pr": json.Number("0"), "head": strings.Repeat(digit, 40),
		"treeDigest": treeOf(digit)}))
}

// says sends the agent's grant report and fails unless the core then asks for exactly want. A nil inUse is an agent that
// does not answer.
func (f *fixture) says(t *testing.T, inUse map[string]bool, want ...string) {
	t.Helper()
	asked, err := f.svc.GrantReport(f.ctx, "hangar-prod", inUse)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(want)
	slices.Sort(asked)
	if !slices.Equal(asked, want) {
		t.Fatalf("the core asks for %v, want %v", asked, want)
	}
}

func (f *fixture) revokes(t *testing.T, id string) int {
	t.Helper()
	n := 0
	for _, r := range f.records(t, "deploy.revoke") {
		if ch, _ := r["change"].(map[string]any); ch["id"] == id {
			n++
		}
	}
	return n
}

// question is a fixture whose agent answers, with A cleared and then superseded by B, which holds for people.
func question(t *testing.T) (f *fixture, ks token.KeySet, a, b *gate.Change) {
	t.Helper()
	f, ks = withTokens(t)
	f.says(t, map[string]bool{})
	a = f.pushed(t, "1", imageBump)
	b = f.pushed(t, "2", secret)
	if got := f.get(t, a.ID).State; got != "superseded" || b.State != "holding" {
		t.Fatalf("A is %s, B is %s", got, b.State)
	}
	return f, ks, a, b
}

// B is registered while A is being applied, or before A's outcome has arrived. A keeps its grant while the core asks and after the
// agent says that A is in use, and loses it once, when B is applied.
func TestAVersionInUseKeepsItsGrantUntilItsSuccessorApplies(t *testing.T) {
	f, ks, a, _ := question(t)
	f.inFeed(t, ks, "B is held, A not answered for", a.ID)
	f.says(t, map[string]bool{}, a.ID)
	f.says(t, map[string]bool{a.ID: true})
	f.says(t, map[string]bool{})
	f.clock.advance(week + time.Hour)
	f.refresh(t)
	f.inFeed(t, ks, "a week on, B still held or expired", a.ID)
	if n := f.revokes(t, a.ID); n != 0 {
		t.Fatalf("%d revokes of a version in use", n)
	}
	c := f.pushed(t, "3", imageBump)
	f.inFeed(t, ks, "C is cleared, not applied", a.ID, c.ID)
	f.syncedTree(t, c.ID, treeOf("3"), false)
	f.inFeed(t, ks, "C is applied", c.ID)
	if n := f.revokes(t, a.ID); n != 1 {
		t.Fatalf("%d revokes of A, want one", n)
	}

}

// The same with B itself: people clear it and it is applied.
func TestAVersionInUseEndsWhenTheHeldSuccessorIsClearedAndApplied(t *testing.T) {
	for _, answered := range []bool{true, false} {
		f, ks, a, b := question(t)
		if answered {
			f.says(t, map[string]bool{a.ID: true})
		}
		f.clearedBy(t, b.ID, "root", "erin")
		f.inFeed(t, ks, "B is cleared", a.ID, b.ID)
		f.syncedTree(t, b.ID, treeOf("2"), false)
		f.inFeed(t, ks, "B is applied", b.ID)
		if n := f.revokes(t, a.ID); n != 1 {
			t.Fatalf("answered %t: %d revokes of A, want one", answered, n)
		}
	}
}

// The core's refresh fails for longer than A's token lives, and B is applied before the next one. That refresh must not issue A
// again: nothing would end A after it. The control is a token that is still live.
func TestAnExpiredTokenOfAReplacedVersionIsNotIssuedAgain(t *testing.T) {
	for _, answered := range []bool{true, false} {
		for _, expired := range []bool{true, false} {
			t.Run(fmt.Sprintf("answered %t, expired %t", answered, expired), func(t *testing.T) {
				f, ks, a, b := question(t)
				if answered {
					f.says(t, map[string]bool{a.ID: true})
				}
				if expired {
					f.clock.advance(20 * time.Minute)
				}
				if got := !f.token(t, a.ID).ExpiresAt.After(f.clock.now()); got != expired {
					t.Fatalf("setup: A's token is expired: %t", got)
				}
				f.clearedBy(t, b.ID, "root", "erin")
				f.syncedTree(t, b.ID, treeOf("2"), false)
				if n := f.revokes(t, a.ID); n != 1 {
					t.Fatalf("%d revokes of A, want one", n)
				}
				f.refresh(t)
				f.inFeed(t, ks, "B is applied", b.ID)
				f.says(t, map[string]bool{a.ID: true})
				f.clock.advance(10 * time.Minute)
				f.refresh(t)
				f.inFeed(t, ks, "a later refresh", b.ID)
				if n := f.revokes(t, a.ID); n != 1 {
					t.Fatalf("%d revokes of A, want one", n)
				}
			})
		}
	}
}

// A was applied and then superseded, and its token expired because no refresh ran. B's outcome ends it with one record, as it does for
// a live token, and the next refresh has nothing to end.
func TestAnAppliedVersionWithAnExpiredTokenEndsWithARecord(t *testing.T) {
	for _, expired := range []bool{true, false} {
		t.Run(fmt.Sprintf("expired %t", expired), func(t *testing.T) {
			f, ks := withTokens(t)
			a := f.pushed(t, "1", imageBump)
			f.syncedTree(t, a.ID, treeOf("1"), false)
			b := f.pushed(t, "2", secret)
			if expired {
				f.clock.advance(20 * time.Minute)
			}
			if got := !f.token(t, a.ID).ExpiresAt.After(f.clock.now()); got != expired || !f.tokenLive(t, a.ID) {
				t.Fatalf("setup: A's token is expired: %t", got)
			}
			f.clearedBy(t, b.ID, "root", "erin")
			f.syncedTree(t, b.ID, treeOf("2"), false)
			for _, when := range []string{"B is applied", "a later refresh"} {
				if n := f.revokes(t, a.ID); n != 1 {
					t.Fatalf("%s: %d revokes of A, want one", when, n)
				}
				f.refresh(t)
				f.inFeed(t, ks, when, b.ID)
			}
			if l, err := f.st.LastApplied(f.ctx, "hangar-prod", "prod", "gate-api"); err != nil || l.ChangeID != b.ID {
				t.Fatalf("the target's last applied change: %+v %v", l, err)
			}
		})
	}
}

// ofAnotherKind seeds a change of a pack's kind on the target of c, which is a manifest tree.
func (f *fixture) ofAnotherKind(t *testing.T, c *gate.Change, id, state string, outcome *gate.Outcome) *gate.Change {
	t.Helper()
	n := *f.get(t, c.ID)
	n.ID, n.State, n.PR, n.Outcome = id, state, 99, outcome
	n.Subject, n.Description = nil, &describe.Description{Subject: describe.Subject{Kind: kindstest.KindName, Root: treeOf("other")}}
	f.seed(t, &n)
	return &n
}

// A change of another kind with the same cluster, environment and app replaces no tree: the version that runs, applied or in use by the
// agent's answer, keeps its live token and gets an expired one again. The next tree that is applied ends it.
func TestAnAppliedChangeOfAnotherKindLeavesTheRunningTree(t *testing.T) {
	for _, known := range []string{"applied", "in use"} {
		for _, expired := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, expired %t", known, expired), func(t *testing.T) {
				f, ks := withTokens(t)
				f.says(t, map[string]bool{})
				a := f.pushed(t, "1", imageBump)
				if known == "applied" {
					f.syncedTree(t, a.ID, treeOf("1"), false)
				}
				b := f.pushed(t, "2", secret)
				if known == "in use" {
					f.says(t, map[string]bool{a.ID: true})
				}
				if expired {
					f.clock.advance(20 * time.Minute)
				}
				n := f.ofAnotherKind(t, a, "ch-00000000000000ab", "cleared", nil)
				f.syncedTree(t, n.ID, treeOf("other"), false)
				if got := f.get(t, n.ID).Outcome; got == nil || !got.Applied {
					t.Fatalf("setup: the other kind's outcome: %+v", got)
				}
				if n := f.revokes(t, a.ID); n != 0 {
					t.Fatalf("%d revokes of A by a change of another kind", n)
				}
				f.refresh(t)
				f.inFeed(t, ks, "another kind applied", a.ID)
				f.clearedBy(t, b.ID, "root", "erin")
				f.syncedTree(t, b.ID, treeOf("2"), false)
				if n := f.revokes(t, a.ID); n != 1 {
					t.Fatalf("%d revokes of A after a tree was applied, want one", n)
				}
			})
		}
	}
}

// A superseded change of another kind that was applied has no horizon, so the next change that is applied on its target ends it: a
// tree, or one of its own kind.
func TestASupersededChangeOfAnotherKindEndsWithTheNextApply(t *testing.T) {
	for _, tree := range []bool{true, false} {
		t.Run(fmt.Sprintf("a tree is applied %t", tree), func(t *testing.T) { endsAnotherKind(t, tree) })
	}
}

func endsAnotherKind(t *testing.T, tree bool) {
	t.Helper()
	f, _ := withTokens(t)
	a := f.pushed(t, "1", imageBump)
	old := f.ofAnotherKind(t, a, "ch-00000000000000aa", "superseded", &gate.Outcome{Seq: 1, Applied: true})
	tk := f.token(t, a.ID)
	tk.ChangeID, tk.Nonce = old.ID, "nonce-of-another-kind"
	if err := f.st.Atomic(f.ctx, func(tx store.Tx) error { return tx.PutToken(f.ctx, tk) }); err != nil {
		t.Fatal(err)
	}
	if tree {
		f.syncedTree(t, a.ID, treeOf("1"), false)
	} else {
		next := f.ofAnotherKind(t, a, "ch-00000000000000ab", "cleared", nil)
		f.syncedTree(t, next.ID, treeOf("other"), false)
	}
	if n := f.revokes(t, old.ID); n != 1 || f.tokenLive(t, old.ID) {
		t.Fatalf("%d revokes of the superseded change, want one", n)
	}
	if !f.tokenLive(t, a.ID) {
		t.Fatal("the tree lost its token")
	}
}

// With the same expired tokens, the late outcome of the older Z takes nothing from A, which the agent is asked about (again).
// Another target's outcome takes nothing either. Past A's horizon Z was applied again, and A ends.
func TestAnExpiredTokenOfANewerVersionOutlivesALateOutcome(t *testing.T) {
	for _, answered := range []bool{true, false} {
		for _, past := range []bool{false, true} {
			t.Run(fmt.Sprintf("answered %t, past the horizon %t", answered, past), func(t *testing.T) {
				f, ks := withTokens(t)
				f.says(t, map[string]bool{})
				z := f.pushed(t, "a", imageBump)
				a := f.pushed(t, "1", imageBump)
				f.pushed(t, "2", secret)
				if answered {
					f.says(t, map[string]bool{a.ID: true, z.ID: true})
				}
				if past {
					f.clock.advance(week + time.Hour)
				} else {
					f.clock.advance(20 * time.Minute)
				}
				f.syncedTree(t, z.ID, treeOf("a"), false)
				switch {
				case past && answered:
					if n := f.revokes(t, a.ID); n != 1 {
						t.Fatalf("%d revokes of A, want one", n)
					}
					f.refresh(t)
					f.inFeed(t, ks, "Z again", z.ID)
				case past: // both lapsed without an answer
					f.refresh(t)
					f.inFeed(t, ks, "after the horizon")
				default:
					f.refresh(t)
					f.inFeed(t, ks, "Z's late outcome", a.ID, z.ID)
					f.says(t, map[string]bool{}, a.ID)
					f.says(t, map[string]bool{a.ID: true})
					f.inFeed(t, ks, "A runs", a.ID, z.ID)
					if n := f.revokes(t, a.ID); n != 0 {
						t.Fatalf("%d revokes of A, want none", n)
					}
				}
			})
		}
	}
}

// Only the same target's changes are replaced: one of another environment keeps its expired token's question.
func TestAnAppliedChangeLeavesAnotherTargetsExpiredToken(t *testing.T) {
	f, ks, a, _ := question(t)
	f.says(t, map[string]bool{a.ID: true})
	f.clock.advance(20 * time.Minute)
	other := f.register(t, "ci", change(map[string]any{"objects": imageBump, "cluster": "hangar-prod", "env": "staging", "pr": json.Number("0"),
		"head": strings.Repeat("e", 40), "treeDigest": treeOf("e")}))
	f.syncedIn(t, "staging", other.ID, treeOf("e"))
	if got := f.get(t, other.ID).Outcome; got == nil || !got.Applied {
		t.Fatalf("setup: the other target's outcome: %+v", got)
	}
	f.refresh(t)
	f.inFeed(t, ks, "another target's outcome", a.ID, other.ID)
}

// Z ran and was reported. A is applied, B is registered, and only then A's outcome arrives: it is A's, and Z ends, not A.
func TestALateOutcomeIsAttachedAndEndsTheOlderVersion(t *testing.T) {
	for _, answered := range []bool{false, true} {
		t.Run(fmt.Sprintf("answered %t", answered), func(t *testing.T) {
			f, ks := withTokens(t)
			f.says(t, map[string]bool{})
			z := f.pushed(t, "a", imageBump)
			f.syncedTree(t, z.ID, treeOf("a"), false)
			a := f.pushed(t, "1", imageBump)
			f.pushed(t, "2", secret)
			f.inFeed(t, ks, "B is held", a.ID, z.ID)
			if answered {
				f.says(t, map[string]bool{a.ID: true})
			}
			f.syncedTree(t, a.ID, treeOf("1"), false)
			f.inFeed(t, ks, "A's outcome", a.ID)
			r := f.records(t, "deploy.outcome")
			if got := f.get(t, a.ID); r[len(r)-1]["unattached"] != nil || got.Outcome == nil || !got.Outcome.Applied || !got.Outcome.Matched {
				t.Fatalf("the outcome is not A's: %v, %+v", r[len(r)-1]["unattached"], got.Outcome)
			}
			f.says(t, map[string]bool{}) // known now: nothing to ask
			f.clock.advance(week + time.Hour)
			f.refresh(t)
			f.inFeed(t, ks, "past A's horizon", a.ID)
			l, err := f.st.LastApplied(f.ctx, "hangar-prod", "prod", "gate-api")
			if err != nil || l.ChangeID != a.ID || l.InTime == nil || !*l.InTime {
				t.Fatalf("%+v %v", l, err)
			}
		})
	}
}

// A late outcome of a sync that failed is A's too, and says nothing about whether A is in use.
func TestALateFailedOutcomeLeavesTheQuestionOpen(t *testing.T) {
	f, ks, a, _ := question(t)
	f.synced(t, a.ID, false)
	if got := f.get(t, a.ID); got.Outcome == nil || got.Outcome.Applied {
		t.Fatalf("%+v", got.Outcome)
	}
	f.inFeed(t, ks, "a failed sync", a.ID)
	f.says(t, map[string]bool{}, a.ID)
}

// The outcome of the version before A can arrive after B is registered, while A's sync runs. It takes nothing from A: the agent,
// which looks later, says what becomes of A.
func TestALateOutcomeOfAnOlderVersionLeavesTheQuestionOpen(t *testing.T) {
	f, ks := withTokens(t)
	f.says(t, map[string]bool{})
	z := f.pushed(t, "a", imageBump)
	a := f.pushed(t, "1", imageBump)
	f.pushed(t, "2", secret)
	f.inFeed(t, ks, "both wait for an answer", a.ID, z.ID)
	f.syncedTree(t, z.ID, treeOf("a"), false)
	f.inFeed(t, ks, "Z's outcome", a.ID, z.ID)
	f.says(t, map[string]bool{}, a.ID)
	f.syncedTree(t, a.ID, treeOf("1"), false)
	f.inFeed(t, ks, "A's outcome", a.ID)
}

// The same after the agent said that A is in use. Z's outcome can be a late one, and then A runs; or people went back to Z, and then
// it does not. So the core asks again, and the agent's answer decides.
func TestALateOutcomeOfAnOlderVersionAsksAgainAboutAVersionInUse(t *testing.T) {
	for _, runs := range []bool{true, false} {
		t.Run(fmt.Sprintf("A runs %t", runs), func(t *testing.T) {
			f, ks := withTokens(t)
			f.says(t, map[string]bool{})
			z := f.pushed(t, "a", imageBump)
			a := f.pushed(t, "1", imageBump)
			f.pushed(t, "2", secret)
			f.says(t, map[string]bool{a.ID: true, z.ID: true})
			f.syncedTree(t, z.ID, treeOf("a"), false)
			f.inFeed(t, ks, "Z's outcome", a.ID, z.ID)
			f.says(t, map[string]bool{}, a.ID)
			f.says(t, map[string]bool{a.ID: runs})
			if !runs {
				f.inFeed(t, ks, "A does not run", z.ID)
				if n := f.revokes(t, a.ID); n != 1 {
					t.Fatalf("%d revokes of A, want one", n)
				}
				return
			}
			f.inFeed(t, ks, "A runs", a.ID, z.ID)
			f.says(t, map[string]bool{})
			f.syncedTree(t, a.ID, treeOf("1"), false)
			f.inFeed(t, ks, "A's outcome", a.ID)
		})
	}
}

// Past A's horizon an outcome of Z is no late one: Z was applied again.
func TestAnOlderVersionAppliedAgainEndsAVersionInUse(t *testing.T) {
	f, ks := withTokens(t)
	f.says(t, map[string]bool{})
	z := f.pushed(t, "a", imageBump)
	a := f.pushed(t, "1", imageBump)
	f.pushed(t, "2", secret)
	f.says(t, map[string]bool{a.ID: true, z.ID: true})
	f.clock.advance(week + time.Hour)
	f.refresh(t)
	f.syncedTree(t, z.ID, treeOf("a"), false)
	f.inFeed(t, ks, "Z again", z.ID)
	if n := f.revokes(t, a.ID); n != 1 {
		t.Fatalf("%d revokes of A, want one", n)
	}
}

// An agent that says that A is not in use ends A's token, once.
func TestAChangeNotInUseIsRevokedOnce(t *testing.T) {
	f, ks, a, _ := question(t)
	f.says(t, map[string]bool{}, a.ID)
	f.says(t, map[string]bool{a.ID: false})
	f.inFeed(t, ks, "not in use")
	f.says(t, map[string]bool{a.ID: false})
	f.says(t, map[string]bool{a.ID: true})
	f.syncedTree(t, a.ID, treeOf("1"), false)
	f.refresh(t)
	f.inFeed(t, ks, "after later answers and a late outcome")
	if n := f.revokes(t, a.ID); n != 1 || len(f.records(t, "deploy.revoke")) != 1 {
		t.Fatalf("%d revokes of A, want one", n)
	}
	if f.get(t, a.ID).Outcome != nil {
		t.Fatal("an outcome of a revoked change was attached")
	}
}

// A second answer does not end a token that was answered for, and an answer for a change that is not asked for does nothing.
func TestAnAnswerCountsOnlyForAnOpenQuestion(t *testing.T) {
	f, ks, a, b := question(t)
	f.says(t, map[string]bool{b.ID: true, "ch-nope": true}, a.ID)
	if f.tokenLive(t, b.ID) {
		t.Fatal("an answer gave a held change a token")
	}
	f.says(t, map[string]bool{a.ID: true})
	f.says(t, map[string]bool{a.ID: false})
	f.inFeed(t, ks, "answered true first", a.ID)
	c := f.pushed(t, "3", imageBump) // cleared, never superseded
	f.says(t, map[string]bool{c.ID: false})
	f.inFeed(t, ks, "a cleared change", a.ID, c.ID)
	asked, err := f.svc.GrantReport(f.ctx, "other-cluster", map[string]bool{a.ID: false})
	if err != nil || len(asked) != 0 {
		t.Fatal(asked, err)
	}
	f.inFeed(t, ks, "another cluster's agent", a.ID, c.ID)
}

// Whatever ended or never gave a token, no answer and no outcome makes one live.
func TestNoAnswerGivesATokenBack(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, f *fixture) string
	}{
		{"denied", func(t *testing.T, f *fixture) string {
			a := f.pushed(t, "1", secret)
			if _, err := f.svc.Deny(f.ctx, principals["erin"], a.ID, "no", ""); err != nil {
				t.Fatal(err)
			}
			f.pushed(t, "2", secret)
			return a.ID
		}},
		{"expired", func(t *testing.T, f *fixture) string {
			a := f.pushed(t, "1", secret)
			f.clock.advance(week + time.Hour)
			if _, err := f.svc.Expire(f.ctx); err != nil {
				t.Fatal(err)
			}
			if got := f.get(t, a.ID).State; got != "expired" {
				t.Fatal(got)
			}
			f.pushed(t, "2", secret)
			return a.ID
		}},
		{"superseded while held", func(t *testing.T, f *fixture) string {
			a := f.pushed(t, "1", secret)
			f.pushed(t, "2", secret)
			return a.ID
		}},
		{"an exception before the supersession", func(t *testing.T, f *fixture) string {
			a := f.pushed(t, "1", imageBump)
			f.report(t, exceptionOf(f, "out-of-band", a.ID))
			f.pushed(t, "2", secret)
			return a.ID
		}},
		{"an exception while the question is open", func(t *testing.T, f *fixture) string {
			a := f.pushed(t, "1", imageBump)
			f.pushed(t, "2", secret)
			f.says(t, map[string]bool{}, a.ID)
			f.report(t, exceptionOf(f, "out-of-band", a.ID))
			if n := f.revokes(t, a.ID); n != 1 || f.get(t, a.ID).State != "superseded" {
				t.Fatalf("%d revokes, %s", n, f.get(t, a.ID).State)
			}
			return a.ID
		}},
		{"lapsed", func(t *testing.T, f *fixture) string {
			a := f.pushed(t, "1", imageBump)
			f.clock.advance(week + time.Hour)
			f.pushed(t, "2", secret)
			return a.ID
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, ks := withTokens(t)
			f.says(t, map[string]bool{})
			id := c.setup(t, f)
			for _, used := range []bool{true, false, true} {
				if _, err := f.svc.GrantReport(f.ctx, "hangar-prod", map[string]bool{id: used}); err != nil {
					t.Fatal(err)
				}
				f.syncedTree(t, id, treeOf("1"), false)
				f.refresh(t)
				if f.tokenLive(t, id) {
					t.Fatalf("a token is live after the answer %t", used)
				}
			}
			if _, err := f.st.Feed(f.ctx, "hangar-prod"); err == nil {
				f.inFeed(t, ks, "after every answer")
			}
			if n := f.revokes(t, id); n > 1 {
				t.Fatalf("%d revokes", n)
			}
		})
	}
}

// After the answer "in use" an exception is recorded and the token stays, as for every superseded version that runs. A refused
// attempt says nothing about the change, so it ends no open question either.
func TestAnExceptionAfterTheAnswerLeavesTheToken(t *testing.T) {
	f, ks, a, _ := question(t)
	f.report(t, exceptionOf(f, "attempted-refused", a.ID))
	f.inFeed(t, ks, "a refused attempt", a.ID)
	f.says(t, map[string]bool{a.ID: true})
	f.report(t, exceptionOf(f, "out-of-band", a.ID))
	f.refresh(t)
	f.inFeed(t, ks, "an exception of a version in use", a.ID)
}

// While the question is open, and after it, the token is no clearance.
func TestAChangeAskedForIsNoClearance(t *testing.T) {
	f, ks, a, _ := question(t)
	check := func(when string) {
		t.Helper()
		if c, tk, err := f.svc.Clearance(f.ctx, a.ID); err != nil || tk != nil || c.State != "superseded" {
			t.Fatalf("%s: the read serves %v, %v", when, tk, err)
		}
		if _, err := token.Verify(f.ctx, f.token(t, a.ID).Envelope, ks, token.Options{Issuer: "clearance-test", Now: f.clock.now, Nonces: f.svc}); err == nil {
			t.Fatalf("%s: the nonce check takes the token", when)
		}
	}
	check("open")
	f.clock.advance(10 * time.Minute) // due: the read refreshes it first
	check("open, due for a refresh")
	f.says(t, map[string]bool{a.ID: true})
	check("in use")
}

// An outcome that shows another tree ends a version that was answered for, whether it names no change or an unknown one, and
// leaves a question that is open to the agent.
func TestAnotherTreeEndsAVersionInUse(t *testing.T) {
	for _, c := range []struct {
		name, id, tree string
		mixed, ends    bool
	}{
		{name: "another tree", tree: treeOf("other"), ends: true},
		{name: "another tree, an unknown change", id: "ch-0000000000ab", tree: treeOf("other"), ends: true},
		{name: "its own tree", tree: treeOf("1")},
		{name: "mixed stamps", tree: treeOf("other"), mixed: true},
		{name: "no stamp"},
	} {
		for _, answered := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, answered %t", c.name, answered), func(t *testing.T) {
				f, ks, a, _ := question(t)
				if answered {
					f.says(t, map[string]bool{a.ID: true})
				}
				f.syncedTree(t, c.id, c.tree, c.mixed)
				f.refresh(t)
				if c.ends && answered {
					f.inFeed(t, ks, "another tree")
					if n := f.revokes(t, a.ID); n != 1 {
						t.Fatalf("%d revokes", n)
					}
					return
				}
				f.inFeed(t, ks, "A stays", a.ID)
			})
		}
	}
}

// A cluster whose agent does not answer is not asked: the token is revoked at once.
func TestWithoutAnAnsweringAgentTheTokenIsRevokedAtOnce(t *testing.T) {
	f, ks := withTokens(t)
	f.says(t, nil)
	a := f.pushed(t, "1", imageBump)
	f.pushed(t, "2", secret)
	f.inFeed(t, ks, "an agent that does not answer")
	if n := f.revokes(t, a.ID); n != 1 {
		t.Fatalf("%d revokes", n)
	}
}

// An agent that was replaced by one that does not answer ends the open questions, and not what was answered.
func TestAReportWithoutAnswersEndsTheOpenQuestions(t *testing.T) {
	f, ks, a, _ := question(t)
	f.says(t, map[string]bool{a.ID: true})
	c := f.pushed(t, "3", imageBump)
	f.pushed(t, "4", secret)
	f.says(t, map[string]bool{}, c.ID)
	f.says(t, nil)
	f.inFeed(t, ks, "a report without in_use", a.ID)
	if f.revokes(t, c.ID) != 1 || f.revokes(t, a.ID) != 0 {
		t.Fatal("want one revoke of C and none of A")
	}
	d := f.pushed(t, "5", imageBump)
	f.pushed(t, "6", secret)
	if f.tokenLive(t, d.ID) {
		t.Fatal("the core still asks")
	}
}

// 15 minutes of reports without an answer end the token. Time in which nobody reports does not count, but for the first two
// minutes of it.
func TestAnAgentThatCannotAnswerHas15Minutes(t *testing.T) {
	f, ks, a, _ := question(t)
	f.says(t, map[string]bool{}, a.ID)
	reports := func(d time.Duration) {
		t.Helper()
		for end := f.clock.now().Add(d); f.clock.now().Before(end); {
			f.clock.advance(5 * time.Second)
			f.says(t, map[string]bool{}, a.ID)
		}
	}
	reports(7 * time.Minute)
	for range 12 { // two hours of silence
		f.clock.advance(10 * time.Minute)
		f.refresh(t)
	}
	f.inFeed(t, ks, "nobody reported", a.ID)
	f.says(t, map[string]bool{}, a.ID)
	reports(5*time.Minute + 30*time.Second)
	f.refresh(t)
	f.inFeed(t, ks, "14 and a half minutes", a.ID)
	f.clock.advance(30 * time.Second)
	f.says(t, map[string]bool{})
	f.inFeed(t, ks, "15 minutes")
	if n := f.revokes(t, a.ID); n != 1 {
		t.Fatalf("%d revokes", n)
	}
}

// With no agent that reports, the token ends at the horizon it had before the supersession, and an answer after that is too late.
func TestAnOpenQuestionEndsAtTheHorizonFromBefore(t *testing.T) {
	f, ks := withTokens(t)
	f.says(t, map[string]bool{})
	a := f.pushed(t, "1", imageBump)
	horizon := f.clock.now().Add(week)
	f.clock.advance(3 * 24 * time.Hour)
	f.refresh(t)
	f.pushed(t, "2", secret)
	for f.clock.now().Add(5 * time.Minute).Before(horizon) {
		f.clock.advance(5 * time.Minute)
		if _, _, err := f.svc.Refresh(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	tk := f.token(t, a.ID)
	if tk.RevokedAt != nil || !tk.ExpiresAt.After(f.clock.now()) || tk.ExpiresAt.After(horizon) {
		t.Fatalf("just before the horizon %v: expires %v, revoked %v", horizon, tk.ExpiresAt, tk.RevokedAt)
	}
	f.clock.advance(6 * time.Minute)
	f.says(t, map[string]bool{a.ID: true})
	f.syncedTree(t, a.ID, treeOf("1"), false)
	f.refresh(t)
	f.inFeed(t, ks, "after the horizon")
	if f.tokenLive(t, a.ID) || f.get(t, a.ID).Outcome != nil {
		t.Fatal("A lives on after its horizon")
	}
}

// A target has at most 16 open questions; a later change is revoked at once. Another application's are its own.
func TestATargetHasALimitOfOpenQuestions(t *testing.T) {
	f, ks := withTokens(t)
	f.says(t, map[string]bool{})
	var ids []string
	for i := range gate.MaxOpenUses + 3 {
		f.clock.advance(time.Second)
		c := f.register(t, "ci", change(map[string]any{"objects": imageBump, "pr": json.Number("0"), "head": fmt.Sprintf("%040x", i+1), "treeDigest": treeOf(fmt.Sprint(i))}))
		ids = append(ids, c.ID)
	}
	want := append(slices.Clone(ids[:gate.MaxOpenUses]), ids[len(ids)-1]) // the oldest 16, and the one that is cleared
	f.inFeed(t, ks, "18 superseded", want...)
	for _, id := range ids[gate.MaxOpenUses : len(ids)-1] {
		if n := f.revokes(t, id); n != 1 {
			t.Fatalf("%d revokes of a change over the limit", n)
		}
	}
	other := func(digit string) *gate.Change {
		f.clock.advance(time.Second)
		return f.register(t, "ci", change(map[string]any{"objects": imageBump, "cluster": "hangar-prod", "env": "staging", "pr": json.Number("0"),
			"head": strings.Repeat(digit, 40), "treeDigest": treeOf("s" + digit)}))
	}
	x := other("e")
	other("f")
	if !f.tokenLive(t, x.ID) {
		t.Fatal("another target's questions count against this one")
	}
}

// The mark is in the store: refreshes and a new core over the same store keep the token and the question.
func TestAnOpenQuestionOutlivesRefreshesAndARestart(t *testing.T) {
	f, ks, a, _ := question(t)
	nonce := f.token(t, a.ID).Nonce
	for range 2 {
		f.clock.advance(10 * time.Minute)
		f.refresh(t)
		f.inFeed(t, ks, "refreshed", a.ID)
	}
	next := gate.NewService(f.svc.Config, f.st, f.clock.now)
	next.Owners, next.Directory, next.Tools, next.Parse, next.Tokens = f.svc.Owners, f.svc.Directory, f.svc.Tools, f.svc.Parse, f.svc.Tokens
	f.svc = next
	f.clock.advance(20 * time.Minute) // the core was down for longer than a token lives
	f.refresh(t)
	f.inFeed(t, ks, "after a restart", a.ID)
	if got := f.token(t, a.ID).Nonce; got != nonce {
		t.Fatal("the refresh gave another nonce")
	}
	f.says(t, map[string]bool{}, a.ID)
	f.says(t, map[string]bool{a.ID: true})
	f.clock.advance(time.Hour)
	f.refresh(t)
	f.inFeed(t, ks, "in use", a.ID)
}

// earlier is a store as a core from before the question uses it: it knows nothing of the two tables.
type earlier struct{ store.Store }

type earlierTx struct{ store.Tx }

func (s earlier) Atomic(ctx context.Context, fn func(store.Tx) error) error {
	return s.Store.Atomic(ctx, func(tx store.Tx) error { return fn(earlierTx{tx}) })
}

func (earlierTx) GrantUse(context.Context, string) (store.GrantUse, error) {
	return store.GrantUse{}, store.ErrNotFound
}
func (earlierTx) DeleteGrantUse(context.Context, string) error { return nil }

// After a rollback the earlier core revokes the token at its refresh. The rows it leaves behind give nothing back when this
// release starts again.
func TestARollbackRevokesAndComingBackGivesNothingBack(t *testing.T) {
	for _, answered := range []bool{false, true} {
		f, ks, a, _ := question(t)
		if answered {
			f.says(t, map[string]bool{a.ID: true})
		}
		now := f.svc.Store
		f.svc.Store = earlier{now}
		f.clock.advance(10 * time.Minute)
		f.refresh(t)
		f.inFeed(t, ks, "the earlier core")
		f.svc.Store = now
		f.says(t, map[string]bool{a.ID: true})
		f.syncedTree(t, a.ID, treeOf("1"), false)
		f.refresh(t)
		f.inFeed(t, ks, "back on this release")
		if open, err := f.st.GrantUsesOpen(f.ctx, "hangar-prod"); err != nil || len(open) != 0 {
			t.Fatal(open, err)
		}
	}
}

// writes counts the transactions.
type writes struct {
	store.Store
	n int
}

func (s *writes) Atomic(ctx context.Context, fn func(store.Tx) error) error {
	s.n++
	return s.Store.Atomic(ctx, fn)
}

// A report writes nothing while no change waits for an answer and the agent is of the kind it was.
func TestAReportWithNothingToAskWritesNothing(t *testing.T) {
	f, _ := withTokens(t)
	w := &writes{Store: f.svc.Store}
	f.svc.Store = w
	f.says(t, nil)
	f.says(t, nil)
	if w.n != 0 {
		t.Fatalf("%d writes for an agent that never answered", w.n)
	}
	f.says(t, map[string]bool{})
	if w.n != 1 {
		t.Fatalf("%d writes for the first answer", w.n)
	}
	a := f.pushed(t, "1", imageBump)
	f.syncedTree(t, a.ID, treeOf("1"), false)
	n := w.n
	f.says(t, map[string]bool{})
	f.says(t, map[string]bool{"ch-nope": true})
	if w.n != n {
		t.Fatalf("%d writes for reports with nothing to ask", w.n-n)
	}
}
