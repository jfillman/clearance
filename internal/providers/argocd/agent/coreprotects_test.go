package agent_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/token"
)

// noAnswers are the reads that do not say whether the core protects the environment.
var noAnswers = map[string]func(ctx context.Context, id string) ([]byte, error){
	"unreachable": func(context.Context, string) ([]byte, error) { return nil, errors.New("no route") },
	"not found": func(_ context.Context, id string) ([]byte, error) {
		return nil, &client.APIError{Op: "GET /v1/clearances/" + id, Status: 404, Message: "no such change"}
	},
	"no field": func(_ context.Context, id string) ([]byte, error) { return fmt.Appendf(nil, `{"id":%q}`, id), nil },
	"null": func(_ context.Context, id string) ([]byte, error) {
		return fmt.Appendf(nil, `{"id":%q,"protected":null}`, id), nil
	},
	"another change": func(context.Context, string) ([]byte, error) { return []byte(`{"id":"ch-1","protected":true}`), nil },
	"not a change":   func(context.Context, string) ([]byte, error) { return []byte("<html>"), nil },
}

// tier0 is a tier 0 clearance of ch1 in the protected namespace app-a.
func tier0(w *world) token.Claims {
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	return byPolicy(claim(w.feeds, ch1, "app-a", t0.Add(-time.Minute), deploy("web", hex("a"))), "added")
}

func TestWithoutAnAnswerAChangeGetsNoNewGrantAndIsAskedAboutAgain(t *testing.T) {
	for name, read := range noAnswers {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			var logs bytes.Buffer
			agent.SetLog(w.a, slog.New(slog.NewTextHandler(&logs, nil)))
			c := tier0(w)
			older := claim(w.feeds, ch2, "app-a", t0.Add(-2*time.Minute), deploy("web", hex("b")))
			w.feeds.clearance = read
			w.passes(older, c)
			w.passes(older, c)
			w.noGrant("app-a", ch1)
			if g := w.active("app-a"); g.Name != ch2 {
				t.Errorf("the active grant is %s", g.Name)
			}
			if n := len(w.notFitting()); n != 0 {
				t.Errorf("%d records: nobody said that it does not fit", n)
			}
			if n := strings.Count(logs.String(), "path=/v1/clearances/"+ch1); n != 1 {
				t.Errorf("%d warnings, want 1:\n%s", n, logs.String())
			}
			w.feeds.clearance = nil
			w.passes(older, c)
			if g := w.active("app-a"); g.Name != ch1 {
				t.Errorf("with the answer the active grant is %s", g.Name)
			}
			if n := w.feeds.reads[ch1]; n != 3 {
				t.Errorf("%d reads, want 3", n)
			}
		})
	}
}

// The grant is from before the agent asked: of an older agent, or of a time when the namespace was not protected.
func TestWithoutAnAnswerAGrantThatIsThereStaysAndIsRenewed(t *testing.T) {
	for _, protects := range []bool{true, false} {
		t.Run(fmt.Sprintf("then protected %t", protects), func(t *testing.T) {
			w := newWorld(t)
			c := tier0(w)
			delete(w.kube.ns, "app-a")
			w.passes(c)
			before := w.active("app-a").Spec.ExpiresAt
			tier0(w) // the namespace is protected from here on
			w.feeds.clearance = noAnswers["unreachable"]
			w.feeds.unprotected = map[string]bool{ch1: !protects}
			c.Expires += 300
			w.passes(c)
			if g := w.active("app-a"); g.Name != ch1 || g.Spec.ExpiresAt <= before {
				t.Errorf("the active grant is %s and expires at %s, before at %s", g.Name, g.Spec.ExpiresAt, before)
			}
			w.feeds.clearance = nil
			w.passes(c)
			if ok := w.hasGrant("app-a", ch1); ok != protects {
				t.Errorf("with the answer, a grant: %t", ok)
			}
		})
	}
}

// The same for the objects of a merged grant, which do not name their change, and for what it carries.
func TestWithoutAnAnswerAMergedGrantKeepsWhatItLists(t *testing.T) {
	w := newOptWorld(t)
	opt2(w)
	feedObjs(w, "web", "app-a", ch3, t0.Add(-time.Minute), deploy("web", hex("c")))
	feedObjs(w, "web", "app-a", ch1, t0, deploy("web", hex("a")))
	for i, c := range w.feeds.claims {
		w.feeds.claims[i] = byPolicy(c, "added")
	}
	w.publishSync() // labels the namespace
	w.feeds.clearance = noAnswers["unreachable"]
	feedObjs(w, "web", "app-a", ch2, t0.Add(time.Second), deploy("web", hex("b")))
	last := len(w.feeds.claims) - 1
	w.feeds.claims[last] = byPolicy(w.feeds.claims[last], "added")
	w.publishSync()
	g, ok := w.merged("app-a")
	if ids := carriedIDs(g); !ok || !g.Active() || objKeys(g) != "apps/Deployment/web=a" || len(ids) != 1 || ids[0] != ch3 {
		t.Errorf("the merged grant: %t %s carrying %v", ok, objKeys(g), ids)
	}
}

// A token that is renewed keeps its nonce, and the core does not judge a cleared change again.
func TestEachClearanceIsAskedAboutOnce(t *testing.T) {
	w := newWorld(t)
	c := tier0(w)
	for range 3 {
		w.passes(c)
		c.Expires += 60
	}
	if n := w.feeds.reads[ch1]; n != 1 {
		t.Errorf("%d reads, want 1", n)
	}
	c.Nonce = "another"
	w.passes(c)
	if n := w.feeds.reads[ch1]; n != 2 {
		t.Errorf("%d reads with another token, want 2", n)
	}
}

// What was said to the core about a clearance that does not fit is not said again because a new process has no answer at first.
func TestAClearanceThatDoesNotFitIsNotReportedAgainAfterAPassWithoutAnAnswer(t *testing.T) {
	w := newWorld(t)
	c := tier0(w)
	w.feeds.unprotected = map[string]bool{ch1: true}
	w.passes(c)
	w.a = w.agent()
	w.feeds.clearance = noAnswers["unreachable"]
	w.passes(c)
	w.feeds.clearance = nil
	w.passes(c)
	w.noGrant("app-a", ch1)
	if n := len(w.notFitting()); n != 1 {
		t.Errorf("%d records, want 1", n)
	}
}

// A clearance-api that does not answer holds a pass up for a bounded time, and not the grants of the other changes.
func TestTheReadsOfAPassAreBounded(t *testing.T) {
	w := newWorld(t)
	tier0(w)
	claims := []token.Claims{claim(w.feeds, ch1, "app-a", t0.Add(-2*time.Minute), deploy("web", hex("a")))}
	for i := range 40 {
		claims = append(claims, byPolicy(claim(w.feeds, fmt.Sprintf("ch-%016x", 0x100+i), "app-a", t0.Add(time.Duration(i-60)*time.Second),
			deploy("web", fmt.Sprintf("%064x", 0x100+i))), "added"))
	}
	agent.SetProtectsReads(w.a, 4, 20*time.Millisecond, 50*time.Millisecond)
	var now, most atomic.Int32
	w.feeds.clearance = func(ctx context.Context, _ string) ([]byte, error) {
		n := now.Add(1)
		defer now.Add(-1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	w.passes(claims...)
	if g := w.active("app-a"); g.Name != ch1 || len(w.kube.grants) != 1 {
		t.Errorf("the active grant is %s, of %d", g.Name, len(w.kube.grants))
	}
	if n := most.Load(); n > 4 {
		t.Errorf("%d reads at once, want 4 at most", n)
	}
	if n := len(w.feeds.reads); n >= 40 { // none at all is possible on a busy machine: the time is for the whole pass
		t.Errorf("%d changes asked about: the pass has a limit in time", n)
	}
	w.feeds.clearance = nil
	agent.SetProtectsReads(w.a, 4, time.Minute, time.Minute)
	w.passes(claims...)
	if n := len(w.kube.grants); n != len(claims) {
		t.Errorf("%d grants with the answers, want %d", n, len(claims))
	}
}

// A pass that has no time for all asks the change that has waited longest first, so each is asked again while other reads fail.
func TestEveryChangeWithoutAnAnswerGetsItsTurn(t *testing.T) {
	w := newWorld(t)
	tier0(w)
	var claims []token.Claims
	for i := range 6 {
		claims = append(claims, byPolicy(claim(w.feeds, fmt.Sprintf("ch-%016x", 0x100+i), "app-a", t0.Add(time.Duration(i-60)*time.Second),
			deploy("web", fmt.Sprintf("%064x", 0x100+i))), "added"))
	}
	agent.SetProtectsReads(w.a, 1, time.Minute, 20*time.Millisecond)
	inPass := 0
	w.feeds.clearance = func(ctx context.Context, _ string) ([]byte, error) {
		if inPass++; inPass == 2 {
			<-ctx.Done() // the second read takes what is left of the pass
		}
		return nil, errors.New("no answer")
	}
	waiting := func() (ids []string) {
		for _, c := range claims {
			if w.feeds.reads[c.Subject] < 3 {
				ids = append(ids, c.Subject)
			}
		}
		return ids
	}
	for range 50 {
		inPass = 0
		w.passes(claims...)
		if len(waiting()) == 0 {
			return
		}
	}
	t.Errorf("not asked three times in 50 passes: %v", waiting())
}

// The active grant lists the Namespace once for a hash, for one of the changes that render it so. When that change has gone, one that
// has no answer yet keeps the entry, in a process that has just started too.
func TestWithoutAnAnswerAChangeKeepsTheNamespaceEntryOfAnother(t *testing.T) {
	for _, c := range []struct {
		name, hash string
		keeps      bool
	}{{"the same hash", "d", true}, {"another hash", "e", false}} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
			runs := claim(w.feeds, ch1, "app-a", t0.Add(-3*time.Minute), deploy("web", hex("a")))
			waits := byPolicy(withNS(claim(w.feeds, ch2, "app-a", t0.Add(-2*time.Minute)), "app-a", hex(c.hash)), "added")
			other := withNS(claim(w.feeds, ch3, "app-a", t0.Add(-time.Minute)), "app-a", hex("d"))
			w.passes(runs, other)
			w.a = w.agent()
			w.feeds.clearance = noAnswers["unreachable"]
			w.passes(runs, waits, other)
			w.passes(runs, waits)
			if got := len(nsEntries(w.active("app-a"))) > 0; got != c.keeps {
				t.Errorf("the Namespace is listed: %t, want %t", got, c.keeps)
			}
		})
	}
}

func TestTheAgentReadsAChangeFromClearanceAPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s %s %s", r.Method, r.URL.Path, r.Header.Get("Authorization"))
	}))
	defer srv.Close()
	got, err := (&agent.HTTPFeeds{Base: srv.URL + "/", Token: staticToken("t")}).Clearance(context.Background(), ch1)
	if want := "GET /v1/clearances/" + ch1 + " Bearer t"; err != nil || string(got) != want {
		t.Errorf("%s %v, want %s", got, err, want)
	}
}
