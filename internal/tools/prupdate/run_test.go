package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeAPI struct {
	prs      []PR
	conflict map[int]bool
	calls    []string
	fail     map[string]error // by call, such as "update 11"
	states   []string         // merge state of #10 on each successive ListPRs
	lists    int
}

func (f *fakeAPI) ListPRs(context.Context, string) ([]PR, error) {
	if f.lists < len(f.states) {
		byNum(f.prs, 10).MergeState = f.states[f.lists]
	}
	f.lists++
	return append([]PR(nil), f.prs...), nil
}
func (f *fakeAPI) LoadChecks(_ context.Context, p *PR) error {
	return f.fail[fmt.Sprintf("checks %d", p.Number)]
}
func (f *fakeAPI) LoadPushTime(_ context.Context, p *PR) error { return nil }
func (f *fakeAPI) UpdateBranch(_ context.Context, n int, sha string) error {
	f.calls = append(f.calls, fmt.Sprintf("update %d %s", n, sha))
	if f.conflict[n] {
		return ErrConflict
	}
	return f.fail[fmt.Sprintf("update %d", n)]
}
func (f *fakeAPI) AddLabel(_ context.Context, n int, l string) error {
	f.calls = append(f.calls, fmt.Sprintf("label %d %s", n, l))
	return f.fail[fmt.Sprintf("label %d", n)]
}
func (f *fakeAPI) RemoveLabel(_ context.Context, n int, l string) error {
	f.calls = append(f.calls, fmt.Sprintf("unlabel %d %s", n, l))
	return nil
}
func (f *fakeAPI) Comment(_ context.Context, n int, b string) error {
	f.calls = append(f.calls, fmt.Sprintf("comment %d %t", n, strings.Contains(b, ConflictMarker(byNum(f.prs, n).HeadSHA))))
	return nil
}

func TestRunUpdatesOldestArmedOnly(t *testing.T) {
	f := &fakeAPI{prs: loadFixture(t)}
	line, err := run(context.Background(), f, "main", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 || !strings.HasPrefix(f.calls[0], "update 11 ") || !strings.Contains(line, "#11") {
		t.Fatalf("calls = %v, line = %q", f.calls, line)
	}
}

func TestRunConflictLabelsAndMovesOn(t *testing.T) {
	f := &fakeAPI{prs: loadFixture(t), conflict: map[int]bool{11: true}}
	line, err := run(context.Background(), f, "main", false)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"update 11 " + byNum(f.prs, 11).HeadSHA, "comment 11 true", "label 11 needs-rebase", "update 12 " + byNum(f.prs, 12).HeadSHA}
	if strings.Join(f.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %v, want %v", f.calls, want)
	}
	if !strings.Contains(line, "Updated #12") || !strings.Contains(line, "#11 conflicts") {
		t.Fatalf("line = %q", line)
	}
}

func TestRunConflictNotRepeatedForSameHead(t *testing.T) {
	prs := loadFixture(t)
	f := &fakeAPI{prs: prs, conflict: map[int]bool{11: true}}
	if _, err := run(context.Background(), f, "main", false); err != nil {
		t.Fatal(err)
	}
	// Next run: the comment now exists, so #11 is not tried or commented again.
	byNum(f.prs, 11).Comments = []string{ConflictMarker(byNum(f.prs, 11).HeadSHA)}
	byNum(f.prs, 11).Labels = []string{needsRebaseLabel}
	f.calls = nil
	if _, err := run(context.Background(), f, "main", false); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 || !strings.HasPrefix(f.calls[0], "update 12 ") {
		t.Fatalf("calls = %v", f.calls)
	}
}

func TestRunAllConflict(t *testing.T) {
	f := &fakeAPI{prs: loadFixture(t), conflict: map[int]bool{10: true, 11: true, 12: true}}
	line, err := run(context.Background(), f, "main", false)
	if err != nil || !strings.HasPrefix(line, "No update") {
		t.Fatalf("line = %q err = %v", line, err)
	}
}

func TestRunInFlightDoesNothing(t *testing.T) {
	prs := loadFixture(t)
	byNum(prs, 10).MergeState = "BLOCKED"
	byNum(prs, 10).HeadPushedAt = time.Now()
	f := &fakeAPI{prs: prs}
	line, err := run(context.Background(), f, "main", false)
	if err != nil || len(f.calls) != 0 || !strings.Contains(line, "#10") {
		t.Fatalf("calls = %v line = %q err = %v", f.calls, line, err)
	}
}

func TestRunDryRunChangesNothing(t *testing.T) {
	f := &fakeAPI{prs: loadFixture(t)}
	line, err := run(context.Background(), f, "main", true)
	if err != nil || len(f.calls) != 0 || !strings.HasPrefix(line, "Dry run: would update #11") {
		t.Fatalf("calls = %v line = %q err = %v", f.calls, line, err)
	}
}

// --- HTTP level -------------------------------------------------------------------------------------------------

type recorded struct {
	Method, Path, Auth, Body string
}

func testServer(t *testing.T, updateStatus int, updateBody string) (*Client, *[]recorded) {
	t.Helper()
	var mu sync.Mutex
	var got []recorded
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, recorded{r.Method, r.URL.Path, r.Header.Get("Authorization"), string(b)})
		mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/update-branch"):
			w.WriteHeader(updateStatus)
			io.WriteString(w, updateBody)
		case strings.HasSuffix(r.URL.Path, "/labels"), strings.HasSuffix(r.URL.Path, "/comments"):
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return &Client{HTTP: srv.Client(), APIURL: srv.URL, GraphQLURL: srv.URL + "/graphql", Token: "tok", Owner: "example-org", Repo: "example-repo"}, &got
}

func TestHTTPUpdateBranchLabelComment(t *testing.T) {
	c, got := testServer(t, http.StatusAccepted, `{"message":"Updating pull request branch."}`)
	ctx := context.Background()
	if err := c.UpdateBranch(ctx, 7, "abc123"); err != nil {
		t.Fatal(err)
	}
	if err := c.AddLabel(ctx, 7, "needs-rebase"); err != nil {
		t.Fatal(err)
	}
	if err := c.Comment(ctx, 7, "hello"); err != nil {
		t.Fatal(err)
	}
	want := []recorded{
		{"PUT", "/repos/example-org/example-repo/pulls/7/update-branch", "Bearer tok", `{"expected_head_sha":"abc123"}`},
		{"POST", "/repos/example-org/example-repo/issues/7/labels", "Bearer tok", `{"labels":["needs-rebase"]}`},
		{"POST", "/repos/example-org/example-repo/issues/7/comments", "Bearer tok", `{"body":"hello"}`},
	}
	if len(*got) != len(want) {
		t.Fatalf("requests = %+v", *got)
	}
	for i := range want {
		if (*got)[i] != want[i] {
			t.Errorf("request %d = %+v, want %+v", i, (*got)[i], want[i])
		}
	}
}

func TestHTTPUpdateBranch422(t *testing.T) {
	cases := []struct {
		body string
		want error
	}{
		{`{"message":"merge conflict between base and head"}`, ErrConflict},
		{`{"message":"expected head sha didn't match current head ref."}`, ErrHeadMoved},
	}
	for _, tc := range cases {
		c, _ := testServer(t, http.StatusUnprocessableEntity, tc.body)
		if err := c.UpdateBranch(context.Background(), 7, "abc"); err != tc.want {
			t.Errorf("%s: err = %v, want %v", tc.body, err, tc.want)
		}
	}
	c, _ := testServer(t, http.StatusUnprocessableEntity, `{"message":"something else"}`)
	if err := c.UpdateBranch(context.Background(), 7, "abc"); err == nil || err == ErrConflict || err == ErrHeadMoved {
		t.Errorf("unknown 422 should be a plain error, got %v", err)
	}
	c, _ = testServer(t, http.StatusForbidden, `{"message":"forbidden"}`)
	if err := c.UpdateBranch(context.Background(), 7, "abc"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("403 err = %v", err)
	}
}

func TestHTTPConflictFlowEndToEnd(t *testing.T) {
	c, got := testServer(t, http.StatusUnprocessableEntity, `{"message":"merge conflict between base and head"}`)
	f := &fakeAPIOverHTTP{Client: c, prs: loadFixture(t)}
	if _, err := run(context.Background(), f, "main", false); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, r := range *got {
		paths = append(paths, r.Method+" "+strings.TrimPrefix(r.Path, "/repos/example-org/example-repo"))
	}
	// 11 conflicts (update, comment, label), 12 conflicts, 10 conflicts.
	if paths[0] != "PUT /pulls/11/update-branch" || paths[1] != "POST /issues/11/comments" || paths[2] != "POST /issues/11/labels" || paths[3] != "PUT /pulls/12/update-branch" {
		t.Fatalf("paths = %v", paths)
	}
}

// fakeAPIOverHTTP uses the real REST client with canned pull request data.
type fakeAPIOverHTTP struct {
	*Client
	prs []PR
}

func (f *fakeAPIOverHTTP) ListPRs(context.Context, string) ([]PR, error) { return f.prs, nil }
func (f *fakeAPIOverHTTP) LoadChecks(context.Context, *PR) error         { return nil }
func (f *fakeAPIOverHTTP) LoadPushTime(context.Context, *PR) error       { return nil }

func TestHTTPGraphQL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var q struct{ Query string }
		_ = json.Unmarshal(b, &q)
		if strings.Contains(q.Query, "pullRequests(") {
			io.WriteString(w, `{"data":{"repository":{"pullRequests":{"pageInfo":{"hasNextPage":false},"nodes":[
			 {"number":5,"isDraft":false,"isCrossRepository":false,"mergeStateStatus":"BEHIND","headRefOid":"abc","baseRefName":"main",
			  "autoMergeRequest":{"enabledAt":"2026-12-23T09:00:00Z"},"labels":{"nodes":[{"name":"x"}]},"comments":{"nodes":[{"body":"hi"}]}},
			 {"number":6,"isDraft":true,"isCrossRepository":true,"mergeStateStatus":"CLEAN","headRefOid":"def","baseRefName":"main","autoMergeRequest":null,"labels":{"nodes":[]},"comments":{"nodes":[]}}]}}}}`)
			return
		}
		if !strings.Contains(q.Query, "pullRequest(number:5)") || !strings.Contains(q.Query, "isRequired(pullRequestNumber:5)") {
			t.Errorf("checks query = %s", q.Query)
		}
		io.WriteString(w, `{"data":{"repository":{"pullRequest":{"commits":{"nodes":[{"commit":{"statusCheckRollup":{"contexts":{"nodes":[
		 {"__typename":"CheckRun","name":"go","status":"COMPLETED","conclusion":"SUCCESS","isRequired":true},
		 {"__typename":"CheckRun","name":"install","status":"IN_PROGRESS","conclusion":null,"isRequired":true},
		 {"__typename":"StatusContext","context":"ci/x","state":"FAILURE","isRequired":false}]}}}}]}}}}}`)
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), APIURL: srv.URL, GraphQLURL: srv.URL, Token: "t", Owner: "o", Repo: "r"}
	prs, err := c.ListPRs(context.Background(), "main")
	if err != nil || len(prs) != 2 {
		t.Fatalf("prs = %+v err = %v", prs, err)
	}
	if prs[0].AutoMergeAt.IsZero() || prs[0].MergeState != "BEHIND" || !prs[1].Draft || !prs[1].Fork || !prs[1].AutoMergeAt.IsZero() || prs[0].Comments[0] != "hi" {
		t.Fatalf("decoded = %+v", prs)
	}
	if err := c.LoadChecks(context.Background(), &prs[0]); err != nil {
		t.Fatal(err)
	}
	want := []Check{{"go", true, CheckSuccess}, {"install", true, CheckPending}, {"ci/x", false, CheckFailure}}
	if fmt.Sprint(prs[0].Checks) != fmt.Sprint(want) {
		t.Fatalf("checks = %+v", prs[0].Checks)
	}
	if requiredState(prs[0], time.Now()) != CheckPending {
		t.Fatal("required state should be pending")
	}
}

func TestHTTPChecksPaginate(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls++
		if calls == 1 {
			if strings.Contains(string(b), `"cursor"`) {
				t.Errorf("first page must not send a cursor: %s", b)
			}
			io.WriteString(w, `{"data":{"repository":{"pullRequest":{"commits":{"nodes":[{"commit":{"statusCheckRollup":{"contexts":{"pageInfo":{"hasNextPage":true,"endCursor":"c1"},"nodes":[
			 {"__typename":"CheckRun","name":"a","status":"COMPLETED","conclusion":"SUCCESS","isRequired":false}]}}}}]}}}}}`)
			return
		}
		if !strings.Contains(string(b), `"cursor":"c1"`) {
			t.Errorf("second page must send the cursor: %s", b)
		}
		io.WriteString(w, `{"data":{"repository":{"pullRequest":{"commits":{"nodes":[{"commit":{"statusCheckRollup":{"contexts":{"pageInfo":{"hasNextPage":false},"nodes":[
		 {"__typename":"CheckRun","name":"go","status":"COMPLETED","conclusion":"FAILURE","isRequired":true}]}}}}]}}}}}`)
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), APIURL: srv.URL, GraphQLURL: srv.URL, Token: "t", Owner: "o", Repo: "r"}
	pr := PR{Number: 5}
	if err := c.LoadChecks(context.Background(), &pr); err != nil || len(pr.Checks) != 2 || requiredState(pr, time.Now()) != CheckFailure {
		t.Fatalf("checks = %+v err = %v", pr.Checks, err)
	}
}

func TestRunDirtyIsLabelledWithoutUpdate(t *testing.T) {
	prs := loadFixture(t)
	byNum(prs, 11).MergeState = "DIRTY"
	f := &fakeAPI{prs: prs}
	line, err := run(context.Background(), f, "main", false)
	want := []string{"comment 11 true", "label 11 needs-rebase", "update 12 " + byNum(prs, 12).HeadSHA}
	if err != nil || strings.Join(f.calls, "|") != strings.Join(want, "|") || !strings.Contains(line, "#11 conflicts") {
		t.Fatalf("calls = %v line = %q err = %v", f.calls, line, err)
	}
	// Once commented and labelled, the same head is left alone.
	p := byNum(f.prs, 11)
	p.Comments, p.Labels, f.calls = []string{ConflictMarker(p.HeadSHA)}, []string{needsRebaseLabel}, nil
	if _, err := run(context.Background(), f, "main", false); err != nil || len(f.calls) != 1 {
		t.Fatalf("calls = %v err = %v", f.calls, err)
	}
}

func noSleep(t *testing.T) *int {
	t.Helper()
	n, old := 0, sleep
	sleep = func(context.Context, time.Duration) error { n++; return nil }
	t.Cleanup(func() { sleep = old })
	return &n
}

func TestRunRequeriesUnknown(t *testing.T) {
	slept := noSleep(t)
	f := &fakeAPI{prs: loadFixture(t), states: []string{"UNKNOWN", "BEHIND"}}
	if _, err := run(context.Background(), f, "main", false); err != nil || f.lists != 2 || *slept != 1 || len(f.calls) != 1 {
		t.Fatalf("lists = %d slept = %d calls = %v err = %v", f.lists, *slept, f.calls, err)
	}
}

func TestRunUnknownIsBounded(t *testing.T) {
	slept := noSleep(t)
	f := &fakeAPI{prs: loadFixture(t), states: []string{"UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN"}}
	if _, err := run(context.Background(), f, "main", false); err != nil || f.lists != unknownTries || *slept != unknownTries-1 {
		t.Fatalf("lists = %d slept = %d err = %v", f.lists, *slept, err)
	}
}

func TestRunErrorOnOneDoesNotStopTheOthers(t *testing.T) {
	boom := errors.New("HTTP 403: refusing to allow a GitHub App\nto update a workflow")
	f := &fakeAPI{prs: loadFixture(t), fail: map[string]error{"update 11": boom}}
	line, err := run(context.Background(), f, "main", false)
	if !errors.Is(err, boom) || !strings.Contains(line, "Updated #12") || !strings.Contains(line, "#11 failed") || strings.Contains(line, "\n") {
		t.Fatalf("line = %q err = %v", line, err)
	}
}

func TestRunChecksAndLabelErrorsDoNotStop(t *testing.T) {
	prs := loadFixture(t)
	byNum(prs, 10).MergeState = "BLOCKED"
	byNum(prs, 12).MergeState = "DIRTY"
	f := &fakeAPI{prs: prs, fail: map[string]error{"checks 10": errors.New("x"), "label 12": errors.New("y")}}
	line, err := run(context.Background(), f, "main", false)
	if err == nil || !strings.Contains(line, "Updated #11") || !strings.Contains(line, "#10 failed") || !strings.Contains(line, "#12 failed") {
		t.Fatalf("line = %q err = %v", line, err)
	}
}

func TestRunNoRequiredChecksIsSaidAndLabelRemoved(t *testing.T) {
	prs := loadFixture(t)
	p := byNum(prs, 10)
	p.MergeState, p.Labels = "CLEAN", []string{needsRebaseLabel}
	f := &fakeAPI{prs: prs}
	line, err := run(context.Background(), f, "main", false)
	if err != nil || !strings.Contains(line, "no required checks seen on #10") || f.calls[0] != "unlabel 10 needs-rebase" {
		t.Fatalf("calls = %v line = %q err = %v", f.calls, line, err)
	}
}

func TestHTTPPushTimeAndRemoveLabel(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		io.WriteString(w, `[{"after":"other","timestamp":"2026-12-23T11:00:00Z"},{"after":"abc","timestamp":"2026-12-23T10:00:00Z"}]`)
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), APIURL: srv.URL, Token: "t", Owner: "o", Repo: "r"}
	pr := PR{Number: 5, HeadRef: "topic/a", HeadSHA: "abc"}
	if err := c.LoadPushTime(context.Background(), &pr); err != nil || pr.HeadPushedAt.Hour() != 10 {
		t.Fatalf("pushed = %v err = %v", pr.HeadPushedAt, err)
	}
	if err := c.RemoveLabel(context.Background(), 5, needsRebaseLabel); err != nil {
		t.Fatal(err)
	}
	want := "GET /repos/o/r/activity?per_page=30&ref=refs%2Fheads%2Ftopic%2Fa|DELETE /repos/o/r/issues/5/labels/needs-rebase"
	if strings.Join(seen, "|") != want {
		t.Fatalf("requests = %v", seen)
	}
}
