package authn

import (
	"context"
	"crypto"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// keySetWorld is the workload verifier and a people's OIDC verifier behind one router and cache, on one clock, each with its
// own key set that the test can break.
type keySetWorld struct {
	t        *testing.T
	clock    atomic.Int64
	local    *localFixture
	people   *refreshFixture
	oidc     *OIDCAuthenticator
	router   *RoutingAuthenticator
	cache    *CachingAuthenticator
	logs     *lockedLog
	peopleIs string
}

const peopleIss = "https://dex.example/dex"

func newKeySetWorld(t *testing.T) *keySetWorld {
	t.Helper()
	k, _ := keys(t)
	w := &keySetWorld{t: t, local: newLocalFixture(t), peopleIs: peopleIss}
	w.clock.Store(localNow.Unix())
	now := func() time.Time { return time.Unix(w.clock.Load(), 0) }
	w.logs = &lockedLog{}
	log := slog.New(slog.NewTextHandler(w.logs, nil))
	w.local.Now, w.local.Keys.Now = now, now
	w.local.Keys.RefreshEvery, w.local.Keys.MaxStale, w.local.Keys.Log = 5*time.Minute, 10*time.Minute, log
	w.people = newRefreshFixture(t, jwksDoc(jwkOf(&k.PublicKey, "k1")))
	w.people.JWKS.Now = now
	w.people.RefreshEvery, w.people.MaxStale, w.people.Log, w.people.Name = 5*time.Minute, 10*time.Minute, log, "people-oidc"
	w.oidc = NewOIDCAuthenticator(peopleIss, "app", w.people.JWKS, []string{"*"})
	w.oidc.Now = now
	w.router = &RoutingAuthenticator{ByIssuer: map[string]Authenticator{peopleIss: w.oidc}, Workload: w.local.LocalWorkloadAuthenticator}
	w.cache = NewCachingAuthenticator(w.router)
	w.cache.Now = now
	return w
}

func (w *keySetWorld) advance(d time.Duration) { w.clock.Add(int64(d / time.Second)) }

func (w *keySetWorld) workloadToken() string {
	k, _ := keys(w.t)
	n := w.clock.Load()
	return localToken(w.t, k, "k1", map[string]any{"iat": n - 10, "exp": n + 3590, "nbf": n - 10, "jti": "w" + strings.Repeat("x", int(n%7))})
}

func (w *keySetWorld) peopleToken(who string) string {
	k, _ := keys(w.t)
	n := w.clock.Load()
	return sign(w.t, map[string]any{"iss": peopleIss, "aud": "app", "sub": who, "email": who + "@example.com", "email_verified": true,
		"iat": n - 10, "exp": n + 3590}, k, map[string]any{"kid": "k1"})
}

func (w *keySetWorld) breakWorkload() {
	w.local.mu.Lock()
	w.local.jwksErr = errors.New("api server unreachable")
	w.local.mu.Unlock()
}

func (w *keySetWorld) breakPeople() { w.people.set(nil, errors.New("issuer unreachable")) }

// idle waits for both key sets' background fetches.
func (w *keySetWorld) idle() {
	w.t.Helper()
	w.people.idle(w.t)
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		w.local.Keys.mu.Lock()
		busy := w.local.Keys.inflight != nil
		w.local.Keys.mu.Unlock()
		if !busy {
			return
		}
	}
	w.t.Fatal("a workload key fetch never finished")
}

func (w *keySetWorld) state(name string) string {
	for _, s := range w.router.KeySets() {
		if s.Name == name {
			return s.State
		}
	}
	return "missing"
}

// A stale people's key set refuses people's tokens only; the workload's keys, the cache and /readyz's verdict are untouched.
func TestAStalePeoplesKeySetDoesNotTakeDownWorkloads(t *testing.T) {
	w := newKeySetWorld(t)
	k, _ := keys(t)
	if _, err := w.cache.Authenticate(bg, w.workloadToken()); err != nil {
		t.Fatal(err)
	}
	if _, err := w.cache.Authenticate(bg, w.peopleToken("alice")); err != nil {
		t.Fatal(err)
	}
	w.breakPeople()
	w.advance(9*time.Minute + 50*time.Second) // inside the limit: the refresh fails, the keys are used
	person := w.peopleToken("bob")
	if _, err := w.cache.Authenticate(bg, person); err != nil {
		t.Fatalf("refused inside the limit: %v", err)
	}
	w.advance(30 * time.Second) // past the limit, with 30 s of the cache entry left
	if _, err := w.cache.Authenticate(bg, person); err == nil {
		t.Fatal("a cached people's principal is served past its key set's limit")
	}
	if got := w.state("people-oidc"); got != KeySetExpired {
		t.Fatalf("people-oidc is %s", got)
	}
	// the workload's keys are untouched: a token, cached or new, is accepted, and the service stays ready
	if _, err := w.cache.Authenticate(bg, w.workloadToken()); err != nil {
		t.Fatalf("a workload token is refused because the people's keys are stale: %v", err)
	}
	if got := w.state("workload"); got == KeySetExpired {
		t.Fatalf("workload is %s", got)
	}
	_, err := w.cache.Authenticate(bg, w.peopleToken("carol"))
	mustRefuse(t, err, "unavailable")
	if err := w.cache.Ready(bg); err != nil {
		t.Fatalf("a stale people's key set made the service unready: %v", err)
	}
	// the issuer answers again: its tokens are back with no restart
	w.people.set(jwksDoc(jwkOf(&k.PublicKey, "k1")), nil)
	w.advance(2 * time.Minute)
	w.idle()
	if _, err := w.cache.Authenticate(bg, w.peopleToken("dave")); err != nil {
		t.Fatalf("still refused after a successful fetch: %v", err)
	}
	if got := w.state("people-oidc"); got != KeySetOK {
		t.Fatalf("people-oidc is %s", got)
	}
}

// And a stale workload key set refuses workload tokens (and is not ready) without touching the people's tokens.
func TestAStaleWorkloadKeySetDoesNotTakeDownPeople(t *testing.T) {
	w := newKeySetWorld(t)
	person := w.peopleToken("alice")
	if _, err := w.cache.Authenticate(bg, person); err != nil {
		t.Fatal(err)
	}
	if _, err := w.cache.Authenticate(bg, w.workloadToken()); err != nil {
		t.Fatal(err)
	}
	w.breakWorkload()
	w.advance(11 * time.Minute)
	_, err := w.cache.Authenticate(bg, w.workloadToken())
	mustRefuse(t, err, "unavailable")
	if err := w.cache.Ready(bg); !errors.Is(err, ErrWorkloadNotReady) {
		t.Fatalf("Ready = %v", err)
	}
	if got := w.state("workload"); got != KeySetExpired {
		t.Fatalf("workload is %s", got)
	}
	if _, err := w.cache.Authenticate(bg, w.peopleToken("bob")); err != nil {
		t.Fatalf("a people's token is refused because the workload keys are stale: %v", err)
	}
	if _, err := w.cache.Authenticate(bg, person); err != nil {
		t.Fatalf("a cached people's principal is refused because the workload keys are stale: %v", err)
	}
	if got := w.state("people-oidc"); got == KeySetExpired {
		t.Fatalf("people-oidc is %s", got)
	}
}

func TestKeySetStatesAndOrder(t *testing.T) {
	w := newKeySetWorld(t)
	got := w.router.KeySets()
	if len(got) != 2 || got[0].Name != "workload" || got[1].Name != "people-oidc" {
		t.Fatalf("%+v", got)
	}
	if w.state("people-oidc") != KeySetUnfetched {
		t.Fatalf("before any fetch: %v", got)
	}
	if _, err := w.cache.Authenticate(bg, w.peopleToken("alice")); err != nil {
		t.Fatal(err)
	}
	st := w.router.KeySets()[1]
	if st.State != KeySetOK || st.RefreshSeconds != 300 || st.MaxStaleSeconds != 600 || st.AgeSeconds != 0 {
		t.Fatalf("%+v", st)
	}
	w.breakPeople()
	for _, c := range []struct {
		advance time.Duration
		want    string
	}{{4 * time.Minute, KeySetOK}, {2 * time.Minute, KeySetStale}, {5 * time.Minute, KeySetExpired}} {
		w.advance(c.advance)
		if got := w.state("people-oidc"); got != c.want {
			t.Fatalf("after +%v: %s, want %s", c.advance, got, c.want)
		}
	}
	if st := w.router.KeySets()[1]; st.AgeSeconds != 660 {
		t.Fatalf("%+v", st)
	}
	// a set with no name (a verifier built outside FromEnv) is not listed, and a tokenreview router lists nothing
	if n := len((&RoutingAuthenticator{Workload: NewWorkloadAuthenticator("c")}).KeySets()); n != 0 {
		t.Fatalf("%d", n)
	}
	if (&CachingAuthenticator{Inner: AuthenticatorFunc(func(context.Context, string) (Principal, error) { return Principal{}, nil })}).KeySets() != nil {
		t.Fatal("a cache over a plain authenticator lists key sets")
	}
}

// Start runs every set's refresh timer, not just the workload's, and a context ends them.
func TestStartRunsEveryKeySetsTimer(t *testing.T) {
	var n atomic.Int32
	k, _ := keys(t)
	doc := jwksDoc(jwkOf(&k.PublicKey, "k1"))
	mk := func(name string) *JWKS {
		return &JWKS{URL: "x", Name: name, MinRefresh: 5 * time.Millisecond, RefreshEvery: 30 * time.Millisecond, MaxStale: time.Hour,
			Fetch: func(context.Context, string) ([]byte, error) { n.Add(1); return doc, nil }}
	}
	people, github, foreign := mk("people-oidc"), mk("github-actions"), mk("foreign-c")
	r := &RoutingAuthenticator{ByIssuer: map[string]Authenticator{
		peopleIss:           NewOIDCAuthenticator(peopleIss, "a", people, []string{"*"}),
		GitHubActionsIssuer: NewGitHubActionsAuthenticator("a", github, nil),
		"https://c.example": NewForeignWorkloadAuthenticator("c", "https://c.example", "a", foreign, []string{"*/*"}),
	}}
	for _, j := range []*JWKS{people, github, foreign} {
		if _, err := j.Key(bg, "k1"); err != nil {
			t.Fatal(err)
		}
	}
	base := n.Load()
	ctx, cancel := context.WithCancel(bg)
	NewCachingAuthenticator(r).Start(ctx)
	deadline := time.Now().Add(30 * time.Second)
	for n.Load() < base+6 && time.Now().Before(deadline) { // two refreshes of each of the three, with no lookups
		time.Sleep(5 * time.Millisecond)
	}
	if n.Load() < base+6 {
		t.Fatalf("%d refreshes from three timers", n.Load()-base)
	}
	cancel()
}

// The stale-keys warning names the set and comes once per failed fetch, for a people's set too.
func TestAPeoplesSetWarnsWhileItsKeysAreStale(t *testing.T) {
	w := newKeySetWorld(t)
	if _, err := w.cache.Authenticate(bg, w.peopleToken("alice")); err != nil {
		t.Fatal(err)
	}
	w.breakPeople()
	w.advance(6 * time.Minute)
	for i := 0; i < 50; i++ {
		if _, err := w.cache.Authenticate(bg, w.peopleToken("alice")); err != nil {
			t.Fatal(err)
		}
	}
	w.idle()
	var warned []string
	for _, l := range w.logs.lines() {
		if strings.Contains(l, "keys=people-oidc") {
			warned = append(warned, l)
		}
	}
	if len(warned) != 1 || !strings.Contains(warned[0], "level=WARN") || !strings.Contains(warned[0], "still in use") {
		t.Fatalf("warnings %q", warned)
	}
}

func TestKeySetSettingsFromEnv(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	people := []string{"CLEARANCE_OIDC_ISSUER", "https://dex.example/dex", "CLEARANCE_OIDC_AUDIENCE", "a", "CLEARANCE_OIDC_ALLOWED_USERS", "*"}
	foreign := []string{"CLEARANCE_FOREIGN_ISSUER", "https://c.example", "CLEARANCE_FOREIGN_CLUSTER", "c", "CLEARANCE_FOREIGN_SERVICE_ACCOUNTS", "*/*"}
	github := []string{"CLEARANCE_GITHUB_OIDC_AUDIENCE", "a"}
	sets := func(a Authenticator) map[string]*JWKS {
		out := map[string]*JWKS{}
		for _, v := range a.(*CachingAuthenticator).Inner.(*RoutingAuthenticator).ByIssuer {
			out[v.(KeySetHolder).KeySet().Name] = v.(KeySetHolder).KeySet()
		}
		return out
	}
	// defaults: every set 5m and 1h, named
	a, err := FromEnv(env(append(append(append([]string{}, people...), foreign...), github...)...))
	if err != nil {
		t.Fatal(err)
	}
	got := sets(a)
	for _, name := range []string{"people-oidc", "foreign-c", "github-actions"} {
		j := got[name]
		if j == nil || j.RefreshEvery != 5*time.Minute || j.MaxStale != time.Hour || j.Log == nil {
			t.Errorf("%s: %+v", name, j)
		}
	}
	// each set takes its own
	a, err = FromEnv(env(append(append(append([]string{"CLEARANCE_OIDC_KEY_REFRESH", "2m", "CLEARANCE_OIDC_KEY_MAX_STALE", "20m",
		"CLEARANCE_FOREIGN_KEY_REFRESH", "3m", "CLEARANCE_FOREIGN_KEY_MAX_STALE", "30m",
		"CLEARANCE_GITHUB_OIDC_KEY_REFRESH", "4m", "CLEARANCE_GITHUB_OIDC_KEY_MAX_STALE", "40m"}, people...), foreign...), github...)...))
	if err != nil {
		t.Fatal(err)
	}
	got = sets(a)
	for name, want := range map[string][2]time.Duration{"people-oidc": {2 * time.Minute, 20 * time.Minute}, "foreign-c": {3 * time.Minute, 30 * time.Minute},
		"github-actions": {4 * time.Minute, 40 * time.Minute}} {
		if j := got[name]; j.RefreshEvery != want[0] || j.MaxStale != want[1] {
			t.Errorf("%s: %v %v", name, j.RefreshEvery, j.MaxStale)
		}
	}
	// the list form, per entry
	a, err = FromEnv(env("CLEARANCE_FOREIGN_CLUSTERS", `[{"cluster":"x","issuer":"https://x.example","serviceAccounts":["*/*"],"keyRefresh":"7m","keyMaxStale":"70m"},`+
		`{"cluster":"y","issuer":"https://y.example","serviceAccounts":["*/*"]}]`))
	if err != nil {
		t.Fatal(err)
	}
	got = sets(a)
	if j := got["foreign-x"]; j.RefreshEvery != 7*time.Minute || j.MaxStale != 70*time.Minute {
		t.Errorf("foreign-x: %v %v", j.RefreshEvery, j.MaxStale)
	}
	if j := got["foreign-y"]; j.RefreshEvery != 5*time.Minute || j.MaxStale != time.Hour {
		t.Errorf("foreign-y: %v %v", j.RefreshEvery, j.MaxStale)
	}
	for name, c := range map[string]struct {
		e    []string
		want string
	}{
		"people refresh under a minute":      {append([]string{"CLEARANCE_OIDC_KEY_REFRESH", "59s"}, people...), "CLEARANCE_OIDC_KEY_REFRESH"},
		"people refresh over an hour":        {append([]string{"CLEARANCE_OIDC_KEY_REFRESH", "61m", "CLEARANCE_OIDC_KEY_MAX_STALE", "2h"}, people...), "CLEARANCE_OIDC_KEY_REFRESH"},
		"people stale over a day":            {append([]string{"CLEARANCE_OIDC_KEY_MAX_STALE", "25h"}, people...), "CLEARANCE_OIDC_KEY_MAX_STALE"},
		"people stale below the refresh":     {append([]string{"CLEARANCE_OIDC_KEY_REFRESH", "10m", "CLEARANCE_OIDC_KEY_MAX_STALE", "5m"}, people...), "shorter than"},
		"github not a duration":              {append([]string{"CLEARANCE_GITHUB_OIDC_KEY_REFRESH", "often"}, github...), "CLEARANCE_GITHUB_OIDC_KEY_REFRESH"},
		"foreign negative":                   {append([]string{"CLEARANCE_FOREIGN_KEY_REFRESH", "-5m"}, foreign...), "CLEARANCE_FOREIGN_KEY_REFRESH"},
		"people settings without an issuer":  {[]string{"CLEARANCE_OIDC_KEY_REFRESH", "5m"}, "need CLEARANCE_OIDC_ISSUER"},
		"foreign settings without an issuer": {[]string{"CLEARANCE_FOREIGN_KEY_MAX_STALE", "1h"}, "need CLEARANCE_FOREIGN_ISSUER"},
		"github settings without audience":   {[]string{"CLEARANCE_GITHUB_OIDC_KEY_MAX_STALE", "1h"}, "need CLEARANCE_GITHUB_OIDC_AUDIENCE"},
		"an entry's refresh under a minute":  {[]string{"CLEARANCE_FOREIGN_CLUSTERS", `[{"cluster":"x","issuer":"https://x.example","serviceAccounts":["*/*"],"keyRefresh":"1s"}]`}, "keyRefresh"},
		"an entry's stale below its refresh": {[]string{"CLEARANCE_FOREIGN_CLUSTERS", `[{"cluster":"x","issuer":"https://x.example","serviceAccounts":["*/*"],"keyRefresh":"10m","keyMaxStale":"5m"}]`}, "shorter than"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := FromEnv(env(c.e...)); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func FuzzParseKeyPolicy(f *testing.F) {
	f.Add("5m", "1h")
	f.Add("", "")
	f.Add("59s", "2m")
	f.Add("1h", "30m")
	f.Add("-1s", "0")
	f.Fuzz(func(t *testing.T, refresh, stale string) {
		p, err := parseKeyPolicy("CLEARANCE_X", refresh, stale)
		if err != nil {
			return
		}
		if p.RefreshEvery < MinKeyRefresh || p.RefreshEvery > MaxKeyRefresh || p.MaxStale < p.RefreshEvery || p.MaxStale > MaxKeyStale {
			t.Fatalf("%q %q accepted as %+v", refresh, stale, p)
		}
	})
}

// A principal cached before a refresh removed (or replaced) the key that verified it is not served after it: the retired-key bound
// holds for cached tokens too.
func TestACachedPrincipalDoesNotOutliveItsKey(t *testing.T) {
	k, other := keys(t)
	for name, next := range map[string][]map[string]any{
		"the key is removed":  {jwkOf(&other.PublicKey, "k2")},
		"the key is replaced": {jwkOf(&other.PublicKey, "k1")}, // same kid, new key material
	} {
		t.Run(name, func(t *testing.T) {
			w := newKeySetWorld(t)
			tok := w.peopleToken("alice")
			if _, err := w.cache.Authenticate(bg, tok); err != nil {
				t.Fatal(err)
			}
			w.people.set(jwksDoc(next...), nil) // the issuer retires the key
			w.advance(5*time.Minute + 5*time.Second)
			// the first hit after the refresh was due starts the fetch and is still served: the bound's "plus one fetch"
			if _, err := w.cache.Authenticate(bg, tok); err != nil {
				t.Fatalf("refused before the refresh finished: %v", err)
			}
			w.idle()
			if _, err := w.cache.Authenticate(bg, tok); err == nil {
				t.Fatal("a cached principal is served after the refresh retired its key")
			}
			_ = k
		})
	}
	// a refresh that keeps the key leaves the cache alone
	w := newKeySetWorld(t)
	tok := w.peopleToken("alice")
	if _, err := w.cache.Authenticate(bg, tok); err != nil {
		t.Fatal(err)
	}
	w.advance(5*time.Minute + 5*time.Second)
	_, _ = w.cache.Authenticate(bg, tok)
	w.idle()
	n := w.people.n.Load()
	if _, err := w.cache.Authenticate(bg, tok); err != nil {
		t.Fatalf("a cached principal is refused though its key is unchanged: %v", err)
	}
	if w.people.n.Load() != n {
		t.Fatal("a cache hit fetched")
	}
}

// guardedAuth is an authenticator whose FreshFor takes time: the cache clock moves while it "waits for a refresh".
type guardedAuth struct {
	calls   atomic.Int32
	onFresh func()
}

func (g *guardedAuth) Authenticate(context.Context, string) (Principal, error) {
	g.calls.Add(1)
	return Principal{ID: "user:a", Kind: KindPerson}, nil
}
func (g *guardedAuth) FreshFor(context.Context, string) error {
	if g.onFresh != nil {
		g.onFresh()
	}
	return nil
}
func (g *guardedAuth) KeyOf(string, string) (crypto.PublicKey, uint64, bool) { return nil, 0, false }

// An entry that expired while FreshFor waited is not served: the token goes to the verifier.
func TestAnEntryThatExpiredDuringTheFreshnessCheckIsNotServed(t *testing.T) {
	k, _ := keys(t)
	var clock atomic.Int64
	clock.Store(1_800_000_000)
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	g := &guardedAuth{}
	c := NewCachingAuthenticator(g)
	c.Now = now
	tok := sign(t, map[string]any{"iss": "https://x.example", "sub": "s", "iat": clock.Load() - 5, "exp": clock.Load() + 3600}, k, map[string]any{"kid": "k1"})
	if _, err := c.Authenticate(bg, tok); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Authenticate(bg, tok); err != nil || g.calls.Load() != 1 {
		t.Fatalf("an unexpired entry is not served from the cache: %v, %d verifier calls", err, g.calls.Load())
	}
	g.onFresh = func() { clock.Add(120) } // the wait outlasts the entry's 60 s
	if _, err := c.Authenticate(bg, tok); err != nil {
		t.Fatal(err)
	}
	if g.calls.Load() != 2 {
		t.Fatalf("%d verifier calls: an entry that expired during the wait was served", g.calls.Load())
	}
}

// countingRouter counts the verifications behind a cache.
type countingRouter struct {
	*RoutingAuthenticator
	calls atomic.Int32
}

func (c *countingRouter) Authenticate(ctx context.Context, tok string) (Principal, error) {
	c.calls.Add(1)
	return c.RoutingAuthenticator.Authenticate(ctx, tok)
}

// The key recorded with a cache entry is the one read around the verification: the first token of a key set that was not fetched
// yet is verified again by the next request (and then cached); once the key set is known, a repeat is a hit.
func TestAnEntryRecordsTheKeyItWasVerifiedWith(t *testing.T) {
	w := newKeySetWorld(t)
	cr := &countingRouter{RoutingAuthenticator: w.router}
	cache := NewCachingAuthenticator(cr)
	cache.Now = func() time.Time { return time.Unix(w.clock.Load(), 0) }
	tok := w.peopleToken("alice")
	for i, want := range []int32{1, 2, 2, 2} { // 1: verified, key set not known before, not cached; 2: verified and cached; then hits
		if _, err := cache.Authenticate(bg, tok); err != nil {
			t.Fatal(err)
		}
		if got := cr.calls.Load(); got != want {
			t.Fatalf("request %d: %d verifications, want %d", i+1, got, want)
		}
	}
}

// A key set passing its stale limit is logged once, as a warning that names the set and says its issuer's tokens are refused, and
// its coming back once, as an info line, however many lookups, status reads and fetches see it.
func TestAKeySetExpiringAndRecoveringIsLoggedOnce(t *testing.T) {
	w := newKeySetWorld(t)
	k, _ := keys(t)
	if _, err := w.cache.Authenticate(bg, w.peopleToken("alice")); err != nil {
		t.Fatal(err)
	}
	count := func(sub string) int {
		n := 0
		for _, l := range w.logs.lines() {
			if strings.Contains(l, "keys=people-oidc") && strings.Contains(l, sub) {
				n++
			}
		}
		return n
	}
	w.breakPeople()
	w.advance(9 * time.Minute)
	w.router.KeySets()
	if count("expired") != 0 {
		t.Fatal("logged expired inside the limit")
	}
	w.advance(2 * time.Minute) // 11 minutes: past the 10 minute limit
	for i := 0; i < 20; i++ {
		w.router.KeySets()
		_, _ = w.cache.Authenticate(bg, w.peopleToken("bob"))
		_ = w.oidc.KeysFresh(bg)
	}
	w.idle()
	if n := count("signing key set expired"); n != 1 {
		t.Fatalf("%d expiry warnings: %q", n, w.logs.lines())
	}
	var line string
	for _, l := range w.logs.lines() {
		if strings.Contains(l, "signing key set expired") {
			line = l
		}
	}
	for _, want := range []string{"level=WARN", "keys=people-oidc", "tokens of this issuer are refused until a fetch succeeds", "key_set_age=", "max_stale=10m0s"} {
		if !strings.Contains(line, want) {
			t.Errorf("the expiry warning lacks %q: %s", want, line)
		}
	}
	if count("recovered") != 0 {
		t.Fatal("logged a recovery before one")
	}
	// the issuer answers: one recovery line, no second expiry
	w.people.set(jwksDoc(jwkOf(&k.PublicKey, "k1")), nil)
	w.advance(2 * time.Minute)
	for i := 0; i < 5; i++ {
		_, _ = w.cache.Authenticate(bg, w.peopleToken("carol"))
	}
	w.idle()
	w.router.KeySets()
	if n := count("signing key set recovered"); n != 1 {
		t.Fatalf("%d recovery lines: %q", n, w.logs.lines())
	}
	if n := count("signing key set expired"); n != 1 {
		t.Fatalf("%d expiry warnings after recovery", n)
	}
	// and a second expiry is a second transition
	w.breakPeople()
	w.advance(11 * time.Minute)
	w.router.KeySets()
	if n := count("signing key set expired"); n != 2 {
		t.Fatalf("%d expiry warnings after a second outage", n)
	}
}

// The timer notices an expiry by itself: with no request and no status read, the warning comes when the limit passes.
func TestTheTimerLogsAnExpiryWithNoRequests(t *testing.T) {
	k, _ := keys(t)
	logs := &lockedLog{}
	var fail atomic.Bool
	j := &JWKS{URL: "x", Name: "people-oidc", MinRefresh: 5 * time.Millisecond, RefreshEvery: 20 * time.Millisecond, MaxStale: 120 * time.Millisecond,
		Log: slog.New(slog.NewTextHandler(logs, nil)),
		Fetch: func(context.Context, string) ([]byte, error) {
			if fail.Load() {
				return nil, errors.New("down")
			}
			return jwksDoc(jwkOf(&k.PublicKey, "k1")), nil
		}}
	if _, err := j.Key(bg, "k1"); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	go j.Run(ctx)
	deadline := time.Now().Add(30 * time.Second)
	has := func() bool {
		for _, l := range logs.lines() {
			if strings.Contains(l, "signing key set expired") {
				return true
			}
		}
		return false
	}
	for !has() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !has() {
		t.Fatalf("no expiry warning from the timer: %q", logs.lines())
	}
}

// abaRouter verifies a token while the key set changes under it: B is installed, the token is verified with B, and A is
// installed again, so the set read before and after the verification is the same, though the token was verified with B.
type abaRouter struct {
	*RoutingAuthenticator
	jwks *JWKS
	a, b []byte
	runs atomic.Int32
}

func (r *abaRouter) Authenticate(ctx context.Context, tok string) (Principal, error) {
	r.runs.Add(1)
	if err := r.jwks.prime(r.b); err != nil {
		return Principal{}, err
	}
	p, err := r.RoutingAuthenticator.Authenticate(ctx, tok)
	if e := r.jwks.prime(r.a); e != nil {
		return Principal{}, e
	}
	return p, err
}

// Two refreshes during one verification (A to B to A): the entry must not be recorded under A, since the token was verified with B.
func TestAKeySetChangingAndReturningDuringAVerificationIsNotCached(t *testing.T) {
	a, b := keys(t)
	w := newKeySetWorld(t)
	docA, docB := jwksDoc(jwkOf(&a.PublicKey, "k1")), jwksDoc(jwkOf(&b.PublicKey, "k1"))
	if err := w.people.prime(docA); err != nil {
		t.Fatal(err)
	}
	r := &abaRouter{RoutingAuthenticator: w.router, jwks: w.people.JWKS, a: docA, b: docB}
	cache := NewCachingAuthenticator(r)
	cache.Now = func() time.Time { return time.Unix(w.clock.Load(), 0) }
	n := w.clock.Load()
	// a token signed by B, which the set holds only while the verification runs
	tok := sign(t, map[string]any{"iss": peopleIss, "aud": "app", "sub": "mallory", "email": "m@example.com", "email_verified": true,
		"iat": n - 10, "exp": n + 3590}, b, map[string]any{"kid": "k1"})
	if _, err := cache.Authenticate(bg, tok); err != nil {
		t.Fatalf("the verification itself should pass: %v", err)
	}
	// the key set is A again, which cannot verify this token: it must be verified again, and refused, not served from the cache
	if _, err := cache.Authenticate(bg, tok); err == nil && r.runs.Load() == 1 {
		t.Fatal("a principal verified with a key that is no longer the issuer's was cached and served")
	}
	if r.runs.Load() != 2 {
		t.Fatalf("%d verifications, want the second request to verify again", r.runs.Load())
	}
}
