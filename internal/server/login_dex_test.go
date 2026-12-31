package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/personcli"
)

// The upgrade note of 0.82.0 (docs/upgrade/notes-by-release.md#sign-in-time-refused), followed once with a real Dex that sends no
// auth_time. .github/workflows/login-dex.yaml starts the Dex of docs/examples/follow-along/practice/sign-in.yaml and sets
//
//	CLEARANCE_TEST_DEX          its issuer
//	CLEARANCE_TEST_CORE_BEFORE  a clearance command of v0.81.0
//	CLEARANCE_TEST_CORE_AFTER   the clearance command of this checkout
//	CLEARANCE_TEST_DSN          Postgres, as for the other tests
//
// Each core is a process of its own, started with the settings that the chart would give it, on one database.

const (
	dexPerson   = "alice@example.com"
	dexPassword = "password" // of the practice person in sign-in.yaml
	dexClient   = "clearance-cli"
)

// dexLogin signs the practice person in with the command line's own code, and answers with the ID token.
func dexLogin(t *testing.T, issuer string) string {
	t.Helper()
	var errs bytes.Buffer
	vars := map[string]string{"CLEARANCE_API_URL": "http://localhost", "CLEARANCE_URL": "http://localhost", "CLEARANCE_OIDC_ISSUER": issuer, "CLEARANCE_OIDC_CLIENT_ID": dexClient}
	kept := &keptToken{}
	env := &personcli.Env{Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: &errs, Store: kept, HTTP: personcli.NewHTTP(20 * time.Second),
		StreamHTTP: personcli.NewHTTP(0), Now: time.Now, StdinTTY: true, Getenv: func(k string) string { return vars[k] }, Version: "test", Prog: "clearance"}
	prompt := regexp.MustCompile(`(?s)To sign in, open\s+(\S+).*?and enter the code\s+(\S+)`)
	entered := false
	env.Sleep = func(ctx context.Context, d time.Duration) error { // between two polls the person enters the code and signs in
		if m := prompt.FindStringSubmatch(errs.String()); m != nil && !entered {
			entered = true
			jar, _ := cookiejar.New(nil)
			c := &http.Client{Jar: jar, Timeout: 20 * time.Second}
			post := func(u string, form url.Values) (string, string) {
				resp, err := c.PostForm(u, form)
				if err != nil {
					t.Fatalf("the browser: %v", err)
				}
				defer resp.Body.Close()
				page, _ := io.ReadAll(resp.Body)
				return resp.Request.URL.String(), string(page)
			}
			at, _ := post(strings.TrimRight(m[1], "/")+"/auth/verify_code", url.Values{"user_code": {m[2]}})
			if _, page := post(at, url.Values{"login": {dexPerson}, "password": {dexPassword}}); !strings.Contains(page, "Login Successful") {
				t.Fatalf("Dex did not sign the person in: %s", page)
			}
		}
		time.Sleep(d)
		return ctx.Err()
	}
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Minute)
	defer stop()
	if code := env.Login(ctx, nil); code != 0 {
		t.Fatalf("login: exit %d: %s", code, errs.String())
	}
	return kept.s.IDToken
}

// coreProcess is a running `clearance core`.
type coreProcess struct {
	t    *testing.T
	url  string
	log  *lockedBuffer
	stop func()
}

func startCore(t *testing.T, binary string, settings map[string]string) *coreProcess {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	logged := &lockedBuffer{}
	cmd := exec.Command(binary, "core", "--listen", addr)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
	for k, v := range settings {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	cmd.Stderr = logged
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _ = cmd.Wait(); close(ended) }()
	stopped := false
	c := &coreProcess{t: t, url: "http://" + addr, log: logged}
	c.stop = func() {
		if stopped {
			return
		}
		stopped = true
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-ended:
		case <-time.After(30 * time.Second):
			_ = cmd.Process.Kill()
			<-ended
			t.Errorf("the core did not stop: %s", logged)
		}
	}
	t.Cleanup(c.stop)
	for range 120 {
		if resp, err := http.Get(c.url + "/readyz"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return c
			}
		}
		select {
		case <-ended:
			t.Fatalf("the core ended: %s", logged)
		case <-time.After(500 * time.Millisecond):
		}
	}
	t.Fatalf("the core is not ready: %s", logged)
	return nil
}

func (c *coreProcess) post(token, path string, body any) answer {
	c.t.Helper()
	req, err := http.NewRequest("POST", c.url+path, strings.NewReader(jsonOf(c.t, body)))
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := answer{status: resp.StatusCode}
	_ = json.NewDecoder(resp.Body).Decode(&out.body)
	return out
}

func TestTheUpgradeWithDex(t *testing.T) {
	issuer := os.Getenv("CLEARANCE_TEST_DEX")
	if issuer == "" {
		t.Skip("CLEARANCE_TEST_DEX is not set")
	}
	before, after := os.Getenv("CLEARANCE_TEST_CORE_BEFORE"), os.Getenv("CLEARANCE_TEST_CORE_AFTER")
	if before == "" || after == "" || os.Getenv("CLEARANCE_TEST_DSN") == "" {
		t.Fatal("CLEARANCE_TEST_CORE_BEFORE, CLEARANCE_TEST_CORE_AFTER and CLEARANCE_TEST_DSN are needed too")
	}
	dsn := pgDSN(t)

	token := dexLogin(t, issuer)
	claims, err := personcli.ParseClaims(token)
	if err != nil {
		t.Fatal(err)
	}
	if !claims.AuthTime.IsZero() {
		t.Fatal("this Dex sends auth_time: docs/core/tokens.md and the upgrade note say that it does not")
	}

	directory := filepath.Join(t.TempDir(), "directory.yaml")
	if err := os.WriteFile(directory, []byte("apiVersion: clearance.directory/v1\ngroups:\n  "+strings.TrimPrefix(owner, "group:default/")+
		":\n    members: [\"user:"+dexPerson+"\"]\napps:\n  gate-api: {owner: "+strings.TrimPrefix(owner, "group:default/")+"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The person also registers the changes: a stand-in for CI, which needs an identity provider of its own.
	base := map[string]string{"CLEARANCE_PRODUCT_DOMAIN": "clearance.example", "CLEARANCE_DSN": dsn, "CLEARANCE_OIDC_ISSUER": issuer,
		"CLEARANCE_OIDC_AUDIENCE": dexClient, "CLEARANCE_OIDC_ALLOWED_USERS": "*@example.com", "CLEARANCE_ADMINS": "user:" + dexPerson,
		"CLEARANCE_VERIFIERS": "user:" + dexPerson, "CLEARANCE_DIRECTORY_FILE": directory}
	limits := map[string]string{"CLEARANCE_FRESH_AUTH_TIER2": "8h", "CLEARANCE_FRESH_AUTH_TIER3_BREAKGLASS": "15m"}

	// sources is sign_in_source of each clear and each opening of break-glass in the database, "none" where there is no such field.
	sources := func() (out []string) {
		conn, err := pgx.Connect(context.Background(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(context.Background())
		rows, err := conn.Query(context.Background(), "SELECT record->>'tool', coalesce(record->>'sign_in_source', 'none') FROM clearance_evidence "+
			"WHERE record->>'tool' IN ('deploy.clear', 'breakglass.open') ORDER BY seq")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var tool, source string
			if err := rows.Scan(&tool, &source); err != nil {
				t.Fatal(err)
			}
			out = append(out, tool+" "+source)
		}
		if rows.Err() != nil {
			t.Fatal(rows.Err())
		}
		return out
	}

	const (
		perWrite = "a later release refuses this"    // 0.81.0's warning for each write
		atStart  = "core/tokens/#sign-in-time-check" // the warning at each start
	)
	var recorded []string
	for i, c := range []struct {
		name, binary, setting string
		limits                bool
		refused               bool
		source                string
		perWrite, atStart     int
	}{
		{"0.81.0, the setting empty", before, "", true, false, "iat", 3, 0}, // the clear, the opening and the closing
		{"upgraded, the setting empty", after, "", true, true, "", 0, 1},
		{"upgraded, accept", after, gate.FreshTokenTimeAccept, true, false, "iat", 0, 0},
		{"upgraded, no limit", after, "", false, false, "none", 0, 0},
	} {
		// Not subtests: each step goes on where the one before it left the database.
		t.Log(c.name)
		settings := map[string]string{}
		for k, v := range base {
			settings[k] = v
		}
		if c.limits {
			for k, v := range limits {
				settings[k] = v
			}
		}
		if c.setting != "" {
			settings["CLEARANCE_FRESH_AUTH_TOKEN_TIME"] = c.setting
		}
		p := startCore(t, c.binary, settings)

		reg := p.post(token, "/v1/clearances", registration(strings.Repeat(string("1234"[i]), 40))).want(t, 200, "")
		if reg.body["tier"] != float64(2) || reg.body["state"] != "holding" {
			t.Fatalf("%s: %v", c.name, reg.body)
		}
		clear := p.post(token, "/v1/clearances/"+reg.body["id"].(string)+"/clear", nil)
		glass := p.post(token, "/v1/breakglass", map[string]any{"reason": "a test", "ttl": "5m", "cluster": "hangar-prod", "env": "prod"})
		if c.refused {
			for what, a := range map[string]answer{"the clear": clear, "break-glass": glass} {
				if a.status != 401 || a.body["rule"] != gate.RuleAuthNotFresh || a.body["sign_in_time"] != gate.SignInTimeNotSent {
					t.Errorf("%s: %s: %d %v", c.name, what, a.status, a.body)
				}
			}
		} else {
			clear.want(t, 200, "")
			id := glass.want(t, 200, "").body["id"].(string)
			p.post(token, "/v1/breakglass/"+id+"/close", nil).want(t, 200, "")
			recorded = append(recorded, "deploy.clear "+c.source, "breakglass.open "+c.source)
		}
		if got := sources(); !slices.Equal(got, recorded) {
			t.Errorf("%s: the records say %q, want %q", c.name, got, recorded)
		}
		p.stop()
		out := p.log.String()
		if n, m := strings.Count(out, perWrite), strings.Count(out, atStart); n != c.perWrite || m != c.atStart {
			t.Errorf("%s: %d warnings for writes and %d at the start, want %d and %d: %s", c.name, n, m, c.perWrite, c.atStart, out)
		}
	}
}
