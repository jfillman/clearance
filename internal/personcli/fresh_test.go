package personcli

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// freshIDP is an IdP with the authorization code flow and no device flow. answer makes the ID token's claims from the
// authorization request; browse is what the person's browser does with the request.
type freshIDP struct {
	srv    *httptest.Server
	asked  url.Values // the authorization request
	tokens []url.Values
	answer func(claims map[string]any)
	noAuth bool
	query  string // what the authorization endpoint ends in
}

func newFreshIDP(t *testing.T) *freshIDP {
	f := &freshIDP{}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		d := map[string]any{"issuer": f.srv.URL, "token_endpoint": f.srv.URL + "/token"}
		if !f.noAuth {
			d["authorization_endpoint"] = f.srv.URL + "/auth" + f.query
		}
		jsonAnswer(w, 200, d)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.tokens = append(f.tokens, r.PostForm)
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if r.PostForm.Get("code") != "the-code" || r.PostForm.Get("redirect_uri") != f.asked.Get("redirect_uri") ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != f.asked.Get("code_challenge") {
			jsonAnswer(w, 400, map[string]any{"error": "invalid_grant"})
			return
		}
		cl := map[string]any{"iss": f.srv.URL, "aud": "clearance", "preferred_username": "erin", "nonce": f.asked.Get("nonce"),
			"exp": t0.Add(time.Hour).Unix(), "iat": t0.Unix(), "auth_time": t0.Unix()}
		if f.answer != nil {
			f.answer(cl)
		}
		jsonAnswer(w, 200, map[string]any{"id_token": jwt(cl), "access_token": "at-secret", "refresh_token": "rt-secret"})
	})
	return f
}

const oldToken = "the token of before"

// freshHarness has a token already, and a browser that does what browse says with the callback address.
func freshHarness(t *testing.T, idp *freshIDP, browse func(t *testing.T, callback string, state string)) *harness {
	h := newHarness(t, "https://api.example")
	h.signIn(oldToken)
	h.setenv("CLEARANCE_OIDC_ISSUER", idp.srv.URL)
	h.setenv("CLEARANCE_OIDC_CLIENT_ID", "clearance")
	h.env.OpenURL = func(u string) error {
		p, err := url.Parse(u)
		if err != nil || !strings.HasPrefix(u, idp.srv.URL+"/auth?") {
			t.Errorf("opened %q", u)
			return nil
		}
		idp.asked = p.Query()
		go browse(t, idp.asked.Get("redirect_uri"), idp.asked.Get("state"))
		return nil
	}
	return h
}

func get(t *testing.T, u string) (int, http.Header, string) {
	resp, err := http.Get(u) //nolint:gosec // the test's own listener
	if err != nil {
		return 0, nil, ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func answers(t *testing.T, callback, state string) {
	get(t, callback+"?"+url.Values{"code": {"the-code"}, "state": {state}}.Encode())
}

func shortWait(t *testing.T, d time.Duration) {
	old := freshWait
	freshWait = d
	t.Cleanup(func() { freshWait = old })
}

func TestFreshLoginAsksForANewSignInAndKeepsOnlyTheIDToken(t *testing.T) {
	idp := newFreshIDP(t) // offers no device flow
	page := make(chan string, 1)
	h := freshHarness(t, idp, func(t *testing.T, callback, state string) {
		code, hd, body := get(t, callback+"?"+url.Values{"code": {"the-code"}, "state": {state}, "session_state": {"<script>x"}}.Encode())
		if code != 200 || hd.Get("Cache-Control") != "no-store" || hd.Get("Referrer-Policy") != "no-referrer" || hd.Get("Content-Security-Policy") != "default-src 'none'" {
			t.Errorf("the page: %d %v", code, hd)
		}
		page <- body
	})
	code, out, errw := h.run((*Env).Login, "--fresh")
	if code != 0 || !strings.Contains(out, "signed in as user:erin") || strings.Contains(errw, "note:") {
		t.Fatalf("%d %q %q", code, out, errw)
	}
	a := idp.asked
	for k, want := range map[string]string{"response_type": "code", "client_id": "clearance", "scope": DefaultScopes, "prompt": "login", "max_age": "0", "code_challenge_method": "S256"} {
		if a.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, a.Get(k), want)
		}
	}
	ru, err := url.Parse(a.Get("redirect_uri"))
	if err != nil || ru.Scheme != "http" || ru.Hostname() != "127.0.0.1" || ru.Port() == "" || ru.Path != "/callback" {
		t.Errorf("redirect_uri %q", a.Get("redirect_uri"))
	}
	if len(a.Get("state")) < 40 || len(a.Get("nonce")) < 40 || a.Get("state") == a.Get("nonce") {
		t.Errorf("state and nonce: %q %q", a.Get("state"), a.Get("nonce"))
	}
	if len(idp.tokens) != 1 || idp.tokens[0].Get("client_secret") != "" || idp.tokens[0].Get("client_id") != "clearance" {
		t.Errorf("token requests: %v", idp.tokens)
	}
	if b := <-page; b != callbackPage {
		t.Errorf("the page shows something else: %q", b)
	}
	st, err := h.store.Get()
	if err != nil || strings.Contains(st.IDToken, "secret") {
		t.Fatalf("stored: %+v %v", st, err)
	}
	if c, _ := ParseClaims(st.IDToken); c.Username != "erin" {
		t.Errorf("stored: %+v", c)
	}
	for _, s := range []string{st.IDToken, "the-code", idp.tokens[0].Get("code_verifier"), "at-secret", "rt-secret"} {
		if strings.Contains(out+errw, s) {
			t.Errorf("printed: %q", s)
		}
	}
	if !strings.Contains(errw, idp.srv.URL+"/auth?") || !strings.Contains(errw, "must register http://127.0.0.1/callback for the client \"clearance\"") {
		t.Errorf("the address to open and the one to register are printed: %q", errw)
	}
	// the listener is gone
	if c, err := net.DialTimeout("tcp", ru.Host, time.Second); err == nil {
		c.Close()
		t.Error("the listener is still open after the login")
	}
	// the next login has new values
	first := a
	if code, _, errw := h.run((*Env).Login, "--fresh"); code != 0 {
		t.Fatalf("%d %q", code, errw)
	}
	for _, k := range []string{"state", "nonce", "code_challenge"} {
		if idp.asked.Get(k) == first.Get(k) {
			t.Errorf("%s is the one of the login before", k)
		}
	}
}

// A request that is not the answer is refused and changes nothing: the login still ends with the right one.
func TestFreshLoginIgnoresWhatIsNotTheAnswer(t *testing.T) {
	idp := newFreshIDP(t)
	h := freshHarness(t, idp, func(t *testing.T, callback, state string) {
		right := "?" + url.Values{"code": {"the-code"}, "state": {state}}.Encode()
		root := strings.TrimSuffix(callback, "/callback")
		for _, u := range []string{callback + "?code=evil&state=wrong", callback + "?code=evil", callback, root + "/" + right, root + "/callback/" + right,
			root + "/favicon.ico", callback + "?error=access_denied&state=wrong"} {
			if code, _, body := get(t, u); code != 404 || strings.Contains(body, "evil") {
				t.Errorf("%s: %d %q", u, code, body)
			}
		}
		if resp, err := http.Post(callback+right, "text/plain", nil); err != nil || resp.StatusCode != 404 {
			t.Errorf("a POST: %v %v", resp, err)
		}
		req, _ := http.NewRequest("GET", callback+right, nil)
		req.Host = "evil.example"
		if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 404 {
			t.Errorf("another host name: %v %v", resp, err)
		}
		answers(t, callback, state)
	})
	if code, out, errw := h.run((*Env).Login, "--fresh"); code != 0 || !strings.Contains(out, "signed in as user:erin") {
		t.Fatalf("%d %q %q", code, out, errw)
	}
	if len(idp.tokens) != 1 {
		t.Errorf("token requests: %v", idp.tokens)
	}
}

func TestTheCallbackTakesOneAnswer(t *testing.T) {
	got := make(chan callback, 1)
	h := callbackHandler("127.0.0.1:1", "s", got)
	ask := func(q string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "http://127.0.0.1:1/callback?"+q, nil)
		h.ServeHTTP(w, r)
		return w.Code
	}
	if a, b := ask("state=s&code=first"), ask("state=s&code=second"); a != 200 || b != 404 {
		t.Errorf("%d %d", a, b)
	}
	if a := <-got; a.code != "first" {
		t.Errorf("%+v", a)
	}
	// the login has read the first answer and is exchanging the code
	if c := ask("state=s&code=third"); c != 404 || len(got) != 0 {
		t.Errorf("after the first was read: %d, %d answers", c, len(got))
	}
}

func TestFreshLoginFailuresLeaveTheOldToken(t *testing.T) {
	set := func(k string, v any) func(map[string]any) { return func(c map[string]any) { c[k] = v } }
	for _, c := range []struct {
		name   string
		answer func(map[string]any)
		browse func(*testing.T, string, string)
		want   string
	}{
		{"a wrong state", nil, func(t *testing.T, cb, _ string) { answers(t, cb, "wrong") }, "no answer from the browser"},
		{"a wrong path", nil, func(t *testing.T, cb, s string) { answers(t, cb+"/x", s) }, "no answer from the browser"},
		{"a wrong nonce", set("nonce", "another"), nil, "nonce"},
		{"no nonce", func(c map[string]any) { delete(c, "nonce") }, nil, "nonce"},
		{"no auth_time", func(c map[string]any) { delete(c, "auth_time") }, nil, "does not say when you signed in"},
		{"no iat", func(c map[string]any) { delete(c, "iat") }, nil, "does not say when you signed in"},
		{"an old auth_time", set("auth_time", t0.Add(-31*time.Second).Unix()), nil, "it reused your sign-in of 31s ago"},
		{"another issuer", set("iss", "https://evil.example"), nil, "issuer"},
		{"another client", set("aud", "other"), nil, "not for client"},
		{"the provider says no", nil, func(t *testing.T, cb, s string) { get(t, cb+"?error=access_denied&state="+s) }, `refused the sign-in: "access_denied"`},
		{"an answer with no code", nil, func(t *testing.T, cb, s string) { get(t, cb+"?state="+s) }, "no code"},
		{"a code of another login", nil, func(t *testing.T, cb, s string) { get(t, cb+"?code=other&state="+s) }, "invalid_grant"},
	} {
		t.Run(c.name, func(t *testing.T) {
			idp := newFreshIDP(t)
			idp.answer = c.answer
			if c.browse == nil {
				c.browse = answers
			}
			shortWait(t, 5*time.Second)
			if strings.HasPrefix(c.want, "no answer") {
				shortWait(t, 300*time.Millisecond)
			}
			h := freshHarness(t, idp, c.browse)
			code, out, errw := h.run((*Env).Login, "--fresh")
			if code != ExitError || !strings.Contains(errw, c.want) || strings.Contains(out, "signed in") {
				t.Errorf("%d %q %q, want %q", code, out, errw, c.want)
			}
			if st, err := h.store.Get(); err != nil || st.IDToken != oldToken {
				t.Errorf("the old token is not what is kept: %+v %v", st, err)
			}
		})
	}
	t.Run("30 s is not old", func(t *testing.T) {
		idp := newFreshIDP(t)
		idp.answer = set("auth_time", t0.Add(-30*time.Second).Unix())
		if code, _, errw := freshHarness(t, idp, answers).run((*Env).Login, "--fresh"); code != 0 {
			t.Errorf("%d %q", code, errw)
		}
	})
	t.Run("an endpoint with a query of its own", func(t *testing.T) {
		idp := newFreshIDP(t)
		idp.query = "?p=x"
		code, _, errw := freshHarness(t, idp, answers).run((*Env).Login, "--fresh")
		if code != 0 || idp.asked.Get("p") != "x" || idp.asked.Get("client_id") != "clearance" || strings.Count(errw, "/auth?") != 1 {
			t.Errorf("%d %v %q", code, idp.asked, errw)
		}
	})
	t.Run("an endpoint with a fragment", func(t *testing.T) {
		idp := newFreshIDP(t)
		idp.query = "?p=x#y"
		if code, _, errw := freshHarness(t, idp, answers).run((*Env).Login, "--fresh"); code != ExitUnavailable || !strings.Contains(errw, "fragment") {
			t.Errorf("%d %q", code, errw)
		}
	})
	t.Run("no browser flow", func(t *testing.T) {
		idp := newFreshIDP(t)
		idp.noAuth = true
		if code, _, errw := freshHarness(t, idp, answers).run((*Env).Login, "--fresh"); code != ExitUnavailable || !strings.Contains(errw, "authorization_endpoint") {
			t.Errorf("%d %q", code, errw)
		}
	})
}

func TestFreshLoginEndsWithTheCommand(t *testing.T) {
	idp := newFreshIDP(t)
	ctx, cancel := context.WithCancel(context.Background())
	var host string
	h := freshHarness(t, idp, func(_ *testing.T, cb, _ string) {
		u, _ := url.Parse(cb)
		host = u.Host
		cancel() // Ctrl-C
	})
	h.errw.Reset()
	if code := h.env.Login(ctx, []string{"--fresh"}); code != ExitError || !strings.Contains(h.errw.String(), "stopped") {
		t.Fatalf("%d %q", code, h.errw.String())
	}
	if c, err := net.DialTimeout("tcp", host, time.Second); err == nil {
		c.Close()
		t.Error("the listener is still open")
	}
	if st, _ := h.store.Get(); st.IDToken != oldToken {
		t.Errorf("stored: %+v", st)
	}
}

// Without a browser here, the printed address is enough.
func TestFreshLoginWithNoBrowserPrintsTheAddress(t *testing.T) {
	shortWait(t, 100*time.Millisecond)
	idp := newFreshIDP(t)
	h := freshHarness(t, idp, answers)
	h.env.OpenURL = nil
	code, _, errw := h.run((*Env).Login, "--fresh")
	if code != ExitError || !strings.Contains(errw, idp.srv.URL+"/auth?") || strings.Count(errw, "must register http://127.0.0.1/callback") != 2 {
		t.Fatalf("%d %q", code, errw)
	}
}
