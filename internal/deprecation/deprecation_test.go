package deprecation

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var testItem = Item{
	ID: "D-test-thing", What: "the test thing", Replacement: "the new thing", DeprecatedIn: "v9.1.0",
	DeprecatedOn: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC), RemoveAfter: time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC),
}

func newTest(t *testing.T) (*Registry, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	return NewRegistry(slog.New(slog.NewTextHandler(&buf, nil)), testItem), &buf
}

func TestUseLogsOncePerProcessAndCounts(t *testing.T) {
	r, buf := newTest(t)
	for range 3 {
		r.Use(testItem.ID)
	}
	if n := strings.Count(buf.String(), "level=WARN"); n != 1 {
		t.Fatalf("want 1 warning, got %d:\n%s", n, buf)
	}
	for _, want := range []string{"the new thing", "2030-06-01", "D-test-thing"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("warning lacks %q: %s", want, buf)
		}
	}
	if r.Count(testItem.ID) != 3 {
		t.Fatalf("count = %d", r.Count(testItem.ID))
	}
	var m bytes.Buffer
	if err := r.WriteMetrics(&m); err != nil {
		t.Fatal(err)
	}
	if want := `clearance_deprecated_use_total{item="D-test-thing"} 3`; !strings.Contains(m.String(), want) {
		t.Fatalf("metrics lack %q:\n%s", want, m.String())
	}
}

func TestUnknownIDCountsNothing(t *testing.T) {
	r, buf := newTest(t)
	r.Use("D-nope")
	r.Use("D-nope")
	if strings.Count(buf.String(), "level=ERROR") != 1 || r.Count("D-nope") != 0 {
		t.Fatalf("unknown id: %s", buf)
	}
	var m bytes.Buffer
	_ = r.WriteMetrics(&m)
	if m.Len() != 0 {
		t.Fatalf("metrics should be empty: %s", m.String())
	}
}

func TestHeadersFormat(t *testing.T) {
	r, _ := newTest(t)
	h := http.Header{}
	r.SetHeaders(h, testItem.ID)
	if got, want := h.Get("Deprecation"), "@"+"1893553445"; got != want { // 2030-01-02T03:04:05Z
		t.Errorf("Deprecation = %q, want %q", got, want)
	}
	if got, want := h.Get("Sunset"), "Sat, 01 Jun 2030 00:00:00 GMT"; got != want {
		t.Errorf("Sunset = %q, want %q", got, want)
	}
	if _, err := http.ParseTime(h.Get("Sunset")); err != nil {
		t.Errorf("Sunset is not an HTTP-date: %v", err)
	}
	if got, want := h.Get("Link"), `<`+DocsURL+`>; rel="deprecation"; type="text/html"`; got != want {
		t.Errorf("Link = %q, want %q", got, want)
	}
}

func TestCLIWarnsOncePerInvocation(t *testing.T) {
	r, _ := newTest(t)
	var e bytes.Buffer
	w := r.NewCLIWarner(&e)
	w.Flag("--old", testItem.ID)
	w.Flag("--old", testItem.ID)
	if n := strings.Count(e.String(), "warning:"); n != 1 {
		t.Fatalf("want 1 warning, got %d:\n%s", n, e.String())
	}
	for _, want := range []string{"--old", "the new thing", "2030-06-01"} {
		if !strings.Contains(e.String(), want) {
			t.Errorf("warning lacks %q: %s", want, e.String())
		}
	}
	// a second invocation warns again
	var e2 bytes.Buffer
	r.NewCLIWarner(&e2).Flag("--old", testItem.ID)
	if e2.Len() == 0 {
		t.Fatal("a new invocation must warn")
	}
}

// TestItemEndToEnd registers one item and shows the log line, the counter, the headers and the CLI warning together.
func TestItemEndToEnd(t *testing.T) {
	r, logs := newTest(t)
	mux := http.NewServeMux()
	mux.Handle("/old", r.Middleware(testItem.ID)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/old")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	var e bytes.Buffer
	r.NewCLIWarner(&e).Flag("--old", testItem.ID)

	var m bytes.Buffer
	_ = r.WriteMetrics(&m)
	t.Logf("log: %s", logs.String())
	t.Logf("metric: %s", m.String())
	t.Logf("headers: Deprecation=%s Sunset=%s Link=%s", resp.Header.Get("Deprecation"), resp.Header.Get("Sunset"), resp.Header.Get("Link"))
	t.Logf("cli: %s", e.String())
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(m.String(), `{item="D-test-thing"} 2`) ||
		resp.Header.Get("Deprecation") == "" || resp.Header.Get("Sunset") == "" || !strings.Contains(resp.Header.Get("Link"), `rel="deprecation"`) ||
		!strings.Contains(e.String(), "--old") {
		t.Fatal("one of log, metric, headers, CLI warning is missing")
	}
}

func TestCLIBeforeUseStillLogs(t *testing.T) {
	r, buf := newTest(t)
	r.NewCLIWarner(&bytes.Buffer{}).Flag("--old", testItem.ID)
	r.Use(testItem.ID)
	if strings.Count(buf.String(), "level=WARN") != 1 {
		t.Fatalf("Use after Flag must log once: %s", buf)
	}
}

func TestUnsetDatesSkipHeaders(t *testing.T) {
	r := NewRegistry(nil, Item{ID: "D-nodates"})
	h := http.Header{}
	r.SetHeaders(h, "D-nodates")
	if h.Get("Deprecation") != "" || h.Get("Sunset") != "" || h.Get("Link") == "" {
		t.Fatalf("headers: %v", h)
	}
}
