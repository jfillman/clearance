package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/personcli"
)

// CF-62 against a real Keycloak: .github/workflows/login-keycloak.yaml starts one with testdata/keycloak-realm.json and sets
// CLEARANCE_TEST_KEYCLOAK to the realm's issuer. The command line's own code signs in and clears, and the core's own
// authenticator verifies the token. The person's browser is keycloakBrowser.

const keycloakPassword = "for-this-test-only" // of the made-up person in the realm file

// keycloakBrowser follows the provider's pages as a person would. It is also the cookie jar: Keycloak marks its cookies Secure
// on http://localhost too, where a real browser sends them and Go's jar does not.
type keycloakBrowser struct {
	mu      sync.Mutex
	host    string
	cookies map[string]string
	asked   int // how often the password was asked for
	page    string
	status  int
}

func (b *keycloakBrowser) SetCookies(u *url.URL, cs []*http.Cookie) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if u.Host != b.host {
		return
	}
	for _, c := range cs {
		if c.MaxAge < 0 || c.Value == "" || !c.Expires.IsZero() && c.Expires.Before(time.Now()) {
			delete(b.cookies, c.Name)
			continue
		}
		b.cookies[c.Name] = c.Value
	}
}

func (b *keycloakBrowser) Cookies(u *url.URL) (out []*http.Cookie) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if u.Host != b.host {
		return nil
	}
	for k, v := range b.cookies {
		out = append(out, &http.Cookie{Name: k, Value: v})
	}
	return out
}

var (
	formTag  = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form>`)
	inputTag = regexp.MustCompile(`(?is)<(?:input|button)\b[^>]*>`)
)

func attribute(tag, name string) string {
	m := regexp.MustCompile(`(?is)\s` + name + `\s*=\s*"([^"]*)"`).FindStringSubmatch(tag)
	if m == nil {
		return ""
	}
	return html.UnescapeString(m[1])
}

// visit opens u, types the name and the password when asked, and says yes to a question. It stops at a page with neither.
func (b *keycloakBrowser) visit(t *testing.T, u string) {
	c := &http.Client{Jar: b, Timeout: 20 * time.Second}
	resp, err := c.Get(u)
	for range 6 {
		if err != nil {
			t.Errorf("the browser: %v", err)
			return
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		b.page, b.status = string(raw), resp.StatusCode
		var action string
		form := url.Values{}
		for _, f := range formTag.FindAllString(b.page, -1) {
			v := url.Values{}
			for _, in := range inputTag.FindAllString(f, -1) {
				if n := attribute(in, "name"); n != "" {
					v.Set(n, attribute(in, "value"))
				}
			}
			if v.Has("password") || v.Has("accept") {
				action, form = attribute(f[:strings.Index(f, ">")+1], "action"), v
				break
			}
		}
		if action == "" {
			return
		}
		if form.Has("password") {
			b.asked++
			form.Set("username", "erin")
			form.Set("password", keycloakPassword)
			form.Del("rememberMe")
		} else {
			form.Del("cancel")
		}
		next, perr := resp.Request.URL.Parse(action)
		if perr != nil {
			t.Errorf("the form's address %q: %v", action, perr)
			return
		}
		resp, err = c.PostForm(next.String(), form)
	}
	t.Error("the provider asks and asks")
}

func TestLoginWithKeycloak(t *testing.T) {
	issuer := os.Getenv("CLEARANCE_TEST_KEYCLOAK")
	if issuer == "" {
		t.Skip("CLEARANCE_TEST_KEYCLOAK is not set")
	}
	iu, err := url.Parse(issuer)
	if err != nil {
		t.Fatal(err)
	}
	const limit = 30 * time.Second // shorter than a deployment may set, so that the test need not wait for minutes
	people := authn.NewOIDCAuthenticator(issuer, "clearance", authn.NewJWKS(issuer+"/protocol/openid-connect/certs"), []string{"erin"})
	people.UserClaim = "preferred_username"
	dev := core.DevAuthenticator()
	cfg := config(t, "")
	cfg.Auth = authn.AuthenticatorFunc(func(ctx context.Context, tok string) (authn.Principal, error) {
		if tok == ci {
			return dev.Authenticate(ctx, tok)
		}
		return people.Authenticate(ctx, tok)
	})
	cfg.Gate.Fresh = gate.Freshness{Tier3Breakglass: limit}
	f := newFixture(t, cfg)
	reg := f.do("POST", "/v1/clearances", ci, secretChange(headSHA)).want(t, 200, "")
	id := reg.body["id"].(string)
	if reg.body["tier"] != float64(3) {
		t.Fatal(reg.body)
	}
	// clearance-api, as far as `changes clear` needs it
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "app": "gate-api", "env": "prod", "tier": 3, "state": "holding"})
	}))
	defer api.Close()

	browser := &keycloakBrowser{host: iu.Host, cookies: map[string]string{}}
	var out, errs bytes.Buffer
	vars := map[string]string{"CLEARANCE_API_URL": api.URL, "CLEARANCE_URL": f.srv.URL, "CLEARANCE_OIDC_ISSUER": issuer, "CLEARANCE_OIDC_CLIENT_ID": "clearance"}
	kept := &keptToken{}
	env := &personcli.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errs, Store: kept, HTTP: personcli.NewHTTP(20 * time.Second),
		StreamHTTP: personcli.NewHTTP(0), Now: time.Now, StdinTTY: true, Getenv: func(k string) string { return vars[k] }, Version: "test", Prog: "clearance"}
	direct := regexp.MustCompile(`\(or open (\S+) directly\)`)
	visited := ""
	env.Sleep = func(ctx context.Context, d time.Duration) error { // between two polls the person approves
		if m := direct.FindStringSubmatch(errs.String()); m != nil && m[1] != visited {
			visited = m[1]
			browser.visit(t, visited)
		}
		time.Sleep(d)
		return ctx.Err()
	}
	run := func(what string, cmd func(*personcli.Env, context.Context, []string) int, args ...string) (int, string) {
		out.Reset()
		errs.Reset()
		code := cmd(env, context.Background(), args)
		t.Logf("%s: exit %d\n%s", what, code, out.String())
		return code, errs.String()
	}

	if code, msg := run("the first login", (*personcli.Env).Login); code != 0 || browser.asked != 1 || strings.Contains(msg, "note:") {
		t.Fatalf("exit %d, asked %d: %s", code, browser.asked, msg)
	}
	time.Sleep(limit + 15*time.Second)

	// The browser still has the session: nobody is asked, and the new token has the old sign-in time.
	code, msg := run("a plain login with the session kept", (*personcli.Env).Login)
	if code != 0 || browser.asked != 1 || !strings.Contains(msg, "it reused your sign-in of ") || !strings.Contains(msg, "login --fresh") {
		t.Fatalf("exit %d, asked %d: %s", code, browser.asked, msg)
	}
	if code, msg = run("a clear with the old sign-in", (*personcli.Env).ChangesClear, id, "--yes"); code != personcli.ExitUnauthorized ||
		!strings.Contains(msg, "this action needs one at most 30s old") || !strings.Contains(msg, "login --fresh") {
		t.Fatalf("exit %d: %s", code, msg)
	}
	if n := countTool(f, "deploy.clear"); n != 0 {
		t.Fatalf("a refused clear wrote %d records", n)
	}

	// An address that is not registered: the provider refuses it on its own page, and the command says what to register.
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	before := kept.s
	var open sync.WaitGroup // the browser may still read the last page when the command has ended
	env.OpenURL = func(u string) error { open.Go(func() { browser.visit(t, u); stop() }); return nil }
	errs.Reset()
	vars["CLEARANCE_OIDC_CLIENT_ID"] = "clearance-no-address"
	code = env.Login(ctx, []string{"--fresh"})
	open.Wait()
	if code == 0 || browser.status != 400 ||
		!strings.Contains(errs.String(), `must register http://127.0.0.1/callback for the client "clearance-no-address"`) || kept.s != before {
		t.Fatalf("exit %d, the provider answered %d: %s", code, browser.status, errs.String())
	}

	vars["CLEARANCE_OIDC_CLIENT_ID"] = "clearance"
	env.OpenURL = func(u string) error { open.Go(func() { browser.visit(t, u) }); return nil }
	code, msg = run("login --fresh with the session kept", (*personcli.Env).Login, "--fresh")
	open.Wait()
	if code != 0 || browser.asked != 2 || strings.Contains(msg, "note:") {
		t.Fatalf("exit %d, asked %d: %s\n%s", code, browser.asked, msg, browser.page)
	}
	if code, msg = run("the same clear", (*personcli.Env).ChangesClear, id, "--yes"); code != 0 || countTool(f, "deploy.clear") != 1 {
		t.Fatalf("exit %d, %d records: %s", code, countTool(f, "deploy.clear"), msg)
	}
}
