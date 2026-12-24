package gate

// A verified grant follows the signed claims: the tier is the token's, and the token is for the change's repository.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/sdk/gate/internal/coretest"
)

// answersTier is a proxy to core that sets the tier of every answer about a change that carries its token.
func answersTier(t *testing.T, core string, tier int) string {
	t.Helper()
	u, err := url.Parse(core)
	if err != nil {
		t.Fatal(err)
	}
	p := httputil.NewSingleHostReverseProxy(u)
	p.ModifyResponse = func(res *http.Response) error {
		if res.Request.Method != http.MethodGet || !strings.HasPrefix(res.Request.URL.Path, "/v1/clearances/") {
			return nil
		}
		raw, err := io.ReadAll(res.Body)
		if err != nil {
			return err
		}
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil && m["token"] != nil {
			m["tier"] = tier
			if raw, err = json.Marshal(m); err != nil {
				return err
			}
		}
		res.Body = io.NopCloser(bytes.NewReader(raw))
		res.ContentLength = int64(len(raw))
		res.Header.Del("Content-Length")
		return nil
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv.URL
}

// The answered tier must be the signed one: any other is refused and nothing is applied.
func TestRunRefusesATierTheTokenDoesNotCarry(t *testing.T) {
	core := coretest.Start(t, "", nil)
	for _, c := range []struct {
		tier int
		ok   bool
	}{{0, false}, {2, false}, {1, true}} { // the change is tier 1
		g := tree(head('a'), "pass")
		res, err := runner(t, answersTier(t, core.URL, c.tier), "", nil).Run(ctxFor(t, 20*time.Second), g)
		if c.ok {
			if err != nil || !res.Applied || g.grant.Tier != 1 || g.grant.Claims.Tier != 1 {
				t.Fatalf("the signed tier: %+v %+v %v", res, g.grant, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "signed for tier 1") || res.Proceed || res.Grant != nil || g.applied.Load() != 0 {
			t.Fatalf("answered tier %d: %+v %v", c.tier, res, err)
		}
	}
}

// A change re-tiered between its registration and its clearance is an honest one: it is granted at the tier it was
// cleared at, which is the one its token carries.
func TestRunGrantsAChangeReTieredWhileItHeld(t *testing.T) {
	core := coretest.Start(t, "", nil)
	proxy := coretest.NewProxy(t, core.URL)
	waits := make(chan struct{})
	var once sync.Once
	proxy.Drop(func(r *http.Request) bool { // drops nothing: it says when the gate waits
		if strings.HasSuffix(r.URL.Path, "/wait") {
			once.Do(func() { close(waits) })
		}
		return false
	})
	r := runner(t, proxy.URL, "", nil)
	g := tree(head('b'), "pending")
	type done struct {
		res *Result
		err error
	}
	out := make(chan done, 1)
	ctx := ctxFor(t, 30*time.Second)
	go func() {
		res, err := r.Run(ctx, g)
		out <- done{res, err}
	}()
	select {
	case <-waits: // registered, holding, and the gate waits on it
	case <-ctx.Done():
		t.Fatal("the gate never waited")
	}
	// Registered again with green checks: the core re-tiers it and clears it by policy.
	again := tree(head('b'), "pass")
	if ch, err := runner(t, core.URL, "", nil).Register(ctx, &again.d, again.p); err != nil || ch.State != "cleared" || ch.Tier != 1 {
		t.Fatalf("cleared: %+v %v", ch, err)
	}
	d := <-out
	if d.err != nil || !d.res.Applied || g.grant.Tier != 1 || g.grant.Claims.Tier != 1 {
		t.Fatalf("%+v %+v %v", d.res, g.grant, d.err)
	}
	if d.res.Change.Tier != 2 {
		t.Fatalf("the change was not registered at another tier than it was cleared at: %+v", d.res.Change)
	}
}

// A token for another repository does not verify; the same repository in another case does.
func TestVerifyTokenBindsTheRepository(t *testing.T) {
	core := coretest.Start(t, "", nil)
	r := runner(t, core.URL, "", nil)
	g := tree(head('c'), "pass")
	g.d.Source.Repo = "Example/Shop"
	res, err := r.Run(ctxFor(t, 20*time.Second), g)
	if err != nil || !res.Applied || g.grant.Claims.Subjects.Repo != "example/shop" {
		t.Fatalf("a repository in mixed case: %+v %v", res, err)
	}
	other := g.d
	other.Source.Repo = "example/other"
	if _, err := r.VerifyToken(ctxFor(t, 10*time.Second), res.Change.ID, &other, g.grant.Token); !errors.Is(err, ErrDigestMismatch) || !strings.Contains(err.Error(), "example/other") {
		t.Fatalf("another repository: %v", err)
	}
}
