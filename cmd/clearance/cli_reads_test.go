package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// fakeAPI is a clearance-api that answers each path with a status and body and records the last query it saw.
type fakeAPI struct {
	mu     sync.Mutex
	status int
	body   string
	query  url.Values
	path   string
}

func (f *fakeAPI) set(status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.body = status, body
}

func (f *fakeAPI) get() (string, url.Values) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.path, f.query
}

func newFakeAPI(t *testing.T) (*fakeAPI, []string) {
	t.Helper()
	f := &fakeAPI{status: 200, body: `{}`}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.path, f.query = r.URL.Path, r.URL.Query()
		st, body := f.status, f.body
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(st)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return f, []string{"CLEARANCE_API_URL=" + srv.URL, "CLEARANCE_TOKEN=" + idToken()}
}

// `coverage`: exit 0 covered, 2 degraded, 3 blind, 8 could not be read; 4 and 5 as everywhere (docs/cli.md).
func TestBinaryCoverageExitCodes(t *testing.T) {
	api, env := newFakeAPI(t)
	one := func(state string) string {
		return `{"scope":"app/a","state":"` + state + `","clean":false,"text":"the statement"}`
	}
	for _, c := range []struct {
		name   string
		status int
		body   string
		code   int
	}{
		{"healthy", 200, one("healthy"), 0},
		{"degraded", 200, one("degraded"), 2},
		{"blind", 200, one("blind"), 3},
		{"an unknown state is not healthy", 200, one("???"), 3},
		{"no scope observed is blind", 200, `{"scopes":[]}`, 3},
		{"worst of many", 200, `{"scopes":[{"scope":"a","state":"healthy"},{"scope":"b","state":"degraded"}]}`, 2},
		{"unauthorized", 401, `{"error":"x"}`, 4},
		{"forbidden", 403, `{"error":"x"}`, 5},
		{"not found is unread, not blind", 404, `{"error":"x"}`, 8},
		{"server error is unread, not blind", 500, `{"error":"x"}`, 8},
		{"a 200 that is not JSON is unread, not covered", 200, `<html>`, 8},
	} {
		api.set(c.status, c.body)
		code, out, errs := runBin(t, env, "coverage", "app/a")
		if code != c.code {
			t.Errorf("%s: exit %d, want %d\nstdout %q\nstderr %q", c.name, code, c.code, out, errs)
		}
		if c.code == 0 && errs != "" {
			t.Errorf("%s: stderr %q on success", c.name, errs)
		}
		if c.status >= 400 && out != "" {
			t.Errorf("%s: stdout %q on a failure", c.name, out)
		}
	}

	// the scope and window reach the api, and JSON output is the api's document
	api.set(200, one("healthy"))
	code, out, _ := runBin(t, env, "coverage", "app/a", "--from", "2026-01-01T00:00:00Z", "-o", "json")
	path, q := api.get()
	if code != 0 || path != "/v1/coverage" || q.Get("scope") != "app/a" || q.Get("from") != "2026-01-01T00:00:00Z" || !strings.Contains(out, `"state": "healthy"`) {
		t.Errorf("coverage json: %d %q %q %v", code, out, path, q)
	}
	code, out, _ = runBin(t, env, "coverage", "app/a", "-o", "table")
	if code != 0 || !strings.HasPrefix(out, "app/a: healthy") {
		t.Errorf("coverage table: %d %q", code, out)
	}
	if code, _, errs := runBin(t, env, "coverage", "a", "b"); code != 2 || errs == "" {
		t.Errorf("two scopes: %d %q, want 2", code, errs)
	}
}

func TestBinaryEvidenceAndChangesListFormatsAndFlags(t *testing.T) {
	api, env := newFakeAPI(t)
	api.set(200, `{"items":[{"seq":7,"ts":"2026-11-03T10:00:00Z","tool":"repo.pr.merge","principal":"user:erin","decision":"deny","coverage":"attempted-refused","app":"web","target":"main"}],"next":null}`)

	code, out, errs := runBin(t, env, "evidence", "--tool", "repo.pr.merge", "--app", "web", "--limit", "5", "-o", "json")
	path, q := api.get()
	if code != 0 || errs != "" || path != "/v1/evidence" || q.Get("tool") != "repo.pr.merge" || q.Get("app") != "web" || q.Get("limit") != "5" {
		t.Fatalf("evidence json: %d %q %q %q %v", code, out, errs, path, q)
	}
	if !strings.HasPrefix(out, "{\n") || !strings.Contains(out, `"repo.pr.merge"`) {
		t.Errorf("json output is not the indented api document: %q", out)
	}
	code, out, _ = runBin(t, env, "evidence", "-o", "jsonl")
	if code != 0 || strings.Count(out, "\n") != 1 || !strings.HasPrefix(out, "{") {
		t.Errorf("jsonl: one record per line expected: %d %q", code, out)
	}
	code, out, _ = runBin(t, env, "evidence", "-o", "table")
	if code != 0 || !strings.HasPrefix(out, "SEQ") || !strings.Contains(out, "attempted-refused") || strings.Contains(out, `"seq"`) {
		t.Errorf("table: %d %q", code, out)
	}

	for _, bad := range [][]string{{"evidence", "--limit", "0"}, {"evidence", "--limit", "201"}, {"evidence", "--since", "yesterday-ish"},
		{"evidence", "stray"}, {"changes", "list", "--since", "soon"}, {"changes", "list", "--limit", "999"}, {"evidence", "-o", "xml"}} {
		if code, out, errs := runBin(t, env, bad...); code != 2 || out != "" || errs == "" {
			t.Errorf("%v: exit %d stdout %q stderr %q, want a usage error (2)", bad, code, out, errs)
		}
	}

	api.set(200, `{"items":[{"id":"chg-1","app":"web","env":"prod","state":"holding","tier":"T2"}],"next":null}`)
	code, out, _ = runBin(t, env, "changes", "list", "--app", "web", "--env", "prod", "--state", "holding", "--tier", "T2", "-o", "json")
	path, q = api.get()
	if code != 0 || path != "/v1/clearances" || q.Get("app") != "web" || q.Get("env") != "prod" || q.Get("state") != "holding" || q.Get("tier") != "T2" || !strings.Contains(out, `"chg-1"`) {
		t.Errorf("changes list: %d %q %q %v", code, out, path, q)
	}
	code, out, _ = runBin(t, env, "changes", "list", "-o", "table")
	if code != 0 || !strings.Contains(out, "chg-1") || strings.Contains(out, `"items"`) {
		t.Errorf("changes list table: %d %q", code, out)
	}

	// failures never exit 0 and never print the token
	for _, st := range []int{401, 403, 404, 500} {
		api.set(st, `{"error":"x"}`)
		code, out, errs := runBin(t, env, "changes", "list")
		if code == 0 || out != "" || strings.Contains(errs, env[1][len("CLEARANCE_TOKEN="):]) {
			t.Errorf("HTTP %d: exit %d stdout %q stderr %q", st, code, out, errs)
		}
	}
}
