package main

// What a gate's readback checked, from the gate to the packet: the Flyway example gate, a core in process, and the packet
// built from that core's store. The core sees every request through a proxy that keeps the bodies and can answer in its
// place, so a test can be a core that is older, or one that will not list the applied changes.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/schemas"
)

const readbackSecret = "s3cr3t-readback-91ab"

// readbackLab is one core, one database and the gate between them.
type readbackLab struct {
	t   *testing.T
	st  store.Store
	url string // of the proxy
	rec *recorder
	db  *fakeFlyway
	// answer, when set, may answer a request in the core's place.
	answer atomic.Pointer[func(w http.ResponseWriter, r *http.Request, body string) bool]
	// readback, when set, runs in place of the readback command after an apply.
	readback func(ctx context.Context) ([]byte, error)
	applied  bool // an apply happened: the next command is the readback, not hold's
	// ahead is how far the core's clock is ahead of the runner's.
	ahead atomic.Int64
	// waiting, when set, is what happens while drift waits; waits are how long it waited, each time.
	waiting func()
	waits   []time.Duration
}

func newReadbackLab(t *testing.T, edited map[string][]byte) *readbackLab {
	t.Helper()
	key, _, _ := keyPair(t)
	gateCoreEnv(t, key, edited)
	t.Setenv("CLEARANCE_VERIFIERS", tfRunner)
	cfg, err := core.FromEnv(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Memory, cfg.Auth, cfg.Version = true, core.DevAuthenticator(), "test"
	ctx, cancel := context.WithCancel(context.Background())
	l := &readbackLab{t: t, rec: &recorder{}, db: &fakeFlyway{}}
	c, err := core.Build(ctx, cfg, func() time.Time { return time.Now().Add(time.Duration(l.ahead.Load())) }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); c.Close() })
	l.st = c.Store
	h := c.Server.Handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if f := l.answer.Load(); f != nil && (*f)(w, r, string(b)) {
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(b))
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	l.url = l.rec.start(t, srv.URL)
	return l
}

func (l *readbackLab) answers(f func(w http.ResponseWriter, r *http.Request, body string) bool) {
	l.answer.Store(&f)
}

func (l *readbackLab) deps() gateDeps {
	run := l.db.runner()
	return gateDeps{env: map[string]string{}, describe: func(ctx context.Context, dir string, argv []string, w io.Writer) ([]byte, error) {
		if l.applied && l.readback != nil {
			return l.readback(ctx)
		}
		return run(ctx, dir, argv, w)
	}, wait: func(_ context.Context, d time.Duration) {
		l.waits = append(l.waits, d)
		if l.waiting != nil {
			l.waiting()
		}
	}}
}

// gate is a copy of the example, its gate.yaml through edits (old, new pairs).
func (l *readbackLab) gate(edits ...string) gateCLI {
	l.t.Helper()
	g := newGateCLI(l.t, l.url, "flyway")
	g.common = append(g.common, "--scope", "db-main", "--env", "prod")
	p := filepath.Join(g.dir, "gate.yaml")
	raw, err := os.ReadFile(p)
	if err != nil {
		l.t.Fatal(err)
	}
	s := string(raw)
	for i := 0; i+1 < len(edits); i += 2 {
		if !strings.Contains(s, edits[i]) {
			l.t.Fatalf("gate.yaml has no %q", edits[i])
		}
		s = strings.ReplaceAll(s, edits[i], edits[i+1])
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		l.t.Fatal(err)
	}
	return g
}

// clear holds and releases what is pending.
func (l *readbackLab) clear(g gateCLI) string {
	l.t.Helper()
	l.applied = false
	code, out, stderr := g.run(l.t, gateHold, l.deps(), greenChecks...)
	if code != exitCleared {
		l.t.Fatalf("hold: exit %d\n%s\n%s", code, out, stderr)
	}
	id := strings.Fields(out)[0]
	if code, out, stderr := g.run(l.t, gateRelease, l.deps(), "--clearance", id); code != exitCleared {
		l.t.Fatalf("release: exit %d\n%s\n%s", code, out, stderr)
	}
	return id
}

func (l *readbackLab) report(g gateCLI, id string, more ...string) (int, string) {
	l.t.Helper()
	l.applied = true
	defer func() { l.applied = false }()
	code, out, stderr := g.run(l.t, gateReport, l.deps(), append([]string{"--clearance", id, "--exit-code", "0"}, more...)...)
	return code, out + stderr
}

func (l *readbackLab) records() []map[string]any {
	l.t.Helper()
	recs, err := l.st.Records(context.Background(), 0, 10000)
	if err != nil {
		l.t.Fatal(err)
	}
	return recs
}

// readbacks are the deploy.readback records of the change.
func (l *readbackLab) readbacks(id string) (out []map[string]any) {
	for _, r := range l.records() {
		if ch, _ := r["change"].(map[string]any); r["tool"] == "deploy.readback" && ch["id"] == id {
			out = append(out, r)
		}
	}
	return out
}

// packet builds the packet of everything so far and writes it; it returns the change and the packet's directory.
func (l *readbackLab) packet(id string) (packet.Change, string) {
	l.t.Helper()
	ctx, now := context.Background(), time.Now().Add(time.Minute)
	res, err := packet.Build(ctx, l.st, packet.Params{From: now.Add(-24 * time.Hour), To: now, Now: now, Version: "test"})
	if err != nil {
		l.t.Fatal(err)
	}
	defer res.Close()
	dir := filepath.Join(l.t.TempDir(), "packet")
	if _, err := packet.Write(ctx, dir, res, nil, nil); err != nil {
		l.t.Fatal(err)
	}
	for _, c := range res.Packet.Changes {
		if c.ID == id {
			return c, dir
		}
	}
	l.t.Fatalf("%s is not in the packet", id)
	return packet.Change{}, ""
}

// wantLines checks the packet's lines for the change, pointer by pointer, in the build and in csv/values.csv.
func (l *readbackLab) wantLines(id string, want map[string]string) packet.Change {
	l.t.Helper()
	c, dir := l.packet(id)
	got := map[string]string{}
	for _, v := range c.Values {
		got[v.Pointer] = v.Line
	}
	if len(got) != len(want) || len(c.Values) != len(want) {
		l.t.Errorf("the packet's lines: %+v, want %v", c.Values, want)
	}
	csv, err := os.ReadFile(filepath.Join(dir, "csv", "values.csv"))
	if err != nil {
		l.t.Fatal(err)
	}
	for p, line := range want {
		if got[p] != line {
			l.t.Errorf("%s: the packet prints %q, want %q", p, got[p], line)
		}
		if !strings.Contains(string(csv), line) {
			l.t.Errorf("values.csv does not say %q:\n%s", line, csv)
		}
	}
	return c
}

// secretForms are the secret, its sha256 and the sha256 of its canonical JSON.
func secretForms(t *testing.T) map[string]string {
	t.Helper()
	cj, err := canon.Canonical(readbackSecret)
	if err != nil {
		t.Fatal(err)
	}
	raw, js := sha256.Sum256([]byte(readbackSecret)), sha256.Sum256(cj)
	return map[string]string{"the secret": readbackSecret, "its sha256": hex.EncodeToString(raw[:]), "the sha256 of its JSON": hex.EncodeToString(js[:])}
}

// noSecret searches the bytes of every request body, every record and every file of the packet.
func (l *readbackLab) noSecret(id string) {
	l.t.Helper()
	places := map[string][]byte{}
	l.rec.mu.Lock()
	places["a request body"] = []byte(strings.Join(l.rec.bodies, "\n"))
	l.rec.mu.Unlock()
	raw, err := json.Marshal(l.records())
	if err != nil {
		l.t.Fatal(err)
	}
	places["a record"] = raw
	_, dir := l.packet(id)
	if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		places["the packet's "+rel] = b
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	for _, f := range []string{"packet.json", "packet.pdf", "csv/values.csv", "evidence/records.jsonl"} {
		if len(places["the packet's "+f]) == 0 {
			l.t.Fatalf("the packet has no %s: nothing was searched", f)
		}
	}
	if !bytes.Contains(places["a request body"], []byte("deploy.outcome")) || !bytes.Contains(raw, []byte("deploy.readback")) {
		l.t.Fatal("the capture missed the outcome or the readback")
	}
	noForms(l.t, places, secretForms(l.t))
}

// noForms searches every place for every form.
func noForms(t *testing.T, places map[string][]byte, forms map[string]string) {
	t.Helper()
	for where, b := range places {
		for what, s := range forms {
			if bytes.Contains(bytes.ToLower(b), []byte(strings.ToLower(s))) {
				t.Errorf("%s is in %s", what, where)
			}
		}
	}
}

func (l *readbackLab) chainVerifies() {
	l.t.Helper()
	if ok, bad := evidence.Verify(l.records()); !ok {
		l.t.Errorf("the chain does not verify at record %d", bad)
	}
}

const (
	lineChecked = "value checked"
	lineDiffers = "value checked: differs from what was cleared"
	linePresent = "present, value not checked"
)

// A clean readback leaves one record that ran, and each declared field prints as checked. A migration of another type
// prints that field as different, beside the digest-mismatch exception, and the exit code is the readback's.
func TestGateReadbackRecordReachesThePacket(t *testing.T) {
	l := newReadbackLab(t, nil)
	a := l.gate()
	l.db.add("Repeatable", "", "view a", "SQL", "Pending")
	idA := l.clear(a)
	l.db.apply("", "view a")
	if code, out := l.report(a, idA); code != exitCleared || !strings.Contains(out, "readback matched") || strings.Contains(out, "warning") {
		t.Fatalf("a clean readback: exit %d\n%s", code, out)
	}
	rs := l.readbacks(idA)
	if len(rs) != 1 {
		t.Fatalf("%d deploy.readback records, want one", len(rs))
	}
	if rb := rs[0]["readback"].(map[string]any); rb["status"] != "ran" || len(rb["values"].([]any)) != 2 {
		t.Errorf("the record: %v", rb)
	}
	if c := l.wantLines(idA, map[string]string{"/type": lineChecked, "/filepath": lineChecked}); c.Readback == nil || c.Readback.Reporter.Name != "flyway-ci" || len(c.Exceptions) != 0 {
		t.Errorf("the change: %+v", c)
	}

	b := l.gate()
	l.db.add("Repeatable", "", "view b", "SQL", "Pending")
	idB := l.clear(b)
	l.db.apply("JDBC", "view b")
	if code, out := l.report(b, idB); code != exitDenied || !strings.Contains(out, "digest-mismatch") {
		t.Fatalf("another type: exit %d\n%s", code, out)
	}
	if c := l.wantLines(idB, map[string]string{"/type": lineDiffers, "/filepath": lineChecked}); len(c.Exceptions) == 0 {
		t.Errorf("the digest-mismatch is not beside the lines: %+v", c)
	}

	// The records are the schema's, and the chain across them verifies.
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.EvidenceV1))
	if err != nil {
		t.Fatal(err)
	}
	sc := jsonschema.NewCompiler()
	if err := sc.AddResource("urn:evidence", doc); err != nil {
		t.Fatal(err)
	}
	s, err := sc.Compile("urn:evidence")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range append(l.readbacks(idA), l.readbacks(idB)...) {
		raw, _ := json.Marshal(r)
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Validate(v); err != nil {
			t.Errorf("a deploy.readback does not validate: %v\n%s", err, raw)
		}
	}
	l.chainVerifies()

	// The offline verifier finds nothing wrong with the packet (2: there is no checkpoint to hold it to).
	_, dir := l.packet(idB)
	if code, out, stderr := cliRun(t, "verify", dir); code != 2 || strings.Contains(out, "ALTERED") {
		t.Errorf("clearance verify: exit %d\n%s\n%s", code, out, stderr)
	}
}

// `run` records the readback as `report` does.
func TestGateRunRecordsItsReadback(t *testing.T) {
	l := newReadbackLab(t, nil)
	g := l.gate()
	l.db.add("Repeatable", "", "view a", "SQL", "Pending")
	deps := l.deps()
	deps.apply = func(context.Context, []string, io.Writer) (int, string, error) {
		l.db.apply("", "view a")
		return 0, "", nil
	}
	code, out, stderr := g.run(t, gateRun, deps, append(greenChecks, "--", "flyway", "migrate")...)
	if code != exitCleared {
		t.Fatalf("run: exit %d\n%s\n%s", code, out, stderr)
	}
	l.wantLines(strings.Fields(out)[0], map[string]string{"/type": lineChecked, "/filepath": lineChecked})
}

// sensitivePack is the Flyway example's pack with a field whose value is a secret.
func sensitivePack(t *testing.T) map[string][]byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "gates", "flyway", "pack.json"))
	if err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	for _, it := range p["itemTypes"].([]any) {
		m := it.(map[string]any)
		m["values"] = append(m["values"].([]any), map[string]any{"pointer": "/password", "sensitive": true})
	}
	out, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{"flyway": out}
}

// A sensitive field prints as present and no more. The secret the target holds, its sha256 and the sha256 of its JSON are
// in no request body, no record and no file of the packet: when the readback maps it as it should, when it hashes it
// against the rules, when the gate refuses that, and when the command prints the secret and then fails.
func TestGateReadbackOfASecretSaysOnlyPresent(t *testing.T) {
	const (
		describeValues = "values: \"{'/type': entry.type, '/filepath': has(entry.filepath) ? entry.filepath : null}\"\n# Only"
		readbackValues = "values: \"{'/type': entry.type, '/filepath': has(entry.filepath) ? entry.filepath : null}\"\n  inventory"
		describeNow    = "values: \"{'/type': entry.type, '/filepath': has(entry.filepath) ? entry.filepath : null, '/password': 'present'}\"\n# Only"
		byPresence     = "values: \"{'/type': entry.type, '/filepath': has(entry.filepath) ? entry.filepath : null, '/password': has(entry.password) ? dyn('present') : null}\"\n  inventory"
		byValue        = "values: \"{'/type': entry.type, '/filepath': has(entry.filepath) ? entry.filepath : null, '/password': has(entry.password) ? entry.password : null}\"\n  inventory"
		marked         = "sensitive: [/password]\nredact:"
	)
	failed := func(reason string) map[string]string {
		s := "not checked: the readback failed (" + reason + ")"
		return map[string]string{"/type": s, "/filepath": s, "/password": s}
	}
	for name, c := range map[string]struct {
		readback string
		marked   bool
		typ      string // what was really applied
		without  bool   // the target has no such field
		fails    bool   // the command prints the secret, then fails and says it again
		code     int
		want     map[string]string
	}{
		"mapped to present": {readback: byPresence, marked: true, code: exitCleared,
			want: map[string]string{"/type": lineChecked, "/filepath": lineChecked, "/password": linePresent}},
		"hashed by a gate.yaml that does not mark it": {readback: byValue, code: exitCleared,
			want: map[string]string{"/type": lineChecked, "/filepath": lineChecked, "/password": linePresent}},
		"hashed beside a difference": {readback: byValue, typ: "JDBC", code: exitDenied,
			want: map[string]string{"/type": lineDiffers, "/filepath": lineChecked, "/password": linePresent}},
		"not there": {readback: byPresence, marked: true, without: true, code: exitDenied,
			want: map[string]string{"/type": lineChecked, "/filepath": lineChecked, "/password": "absent, value not checked"}},
		"mapped to its value and refused": {readback: byValue, marked: true, code: exitDenied, want: failed("output-unreadable")},
		"printed by a command that fails": {readback: byPresence, marked: true, fails: true, code: exitDenied, want: failed("command-failed")},
	} {
		t.Run(name, func(t *testing.T) {
			l := newReadbackLab(t, sensitivePack(t))
			edits := []string{describeValues, describeNow, readbackValues, c.readback}
			if c.marked {
				edits = append(edits, "redact:", marked)
			}
			g := l.gate(edits...)
			l.db.add("Repeatable", "", "view a", "SQL", "Pending")
			id := l.clear(g)
			l.db.apply(c.typ, "view a")
			if !c.without {
				l.db.mu.Lock()
				l.db.migs[0]["password"] = readbackSecret
				l.db.mu.Unlock()
			}
			printed := false
			run := l.db.runner()
			l.readback = func(ctx context.Context) ([]byte, error) {
				out, err := run(ctx, "", nil, io.Discard)
				printed = bytes.Contains(out, []byte(readbackSecret))
				if c.fails {
					return out, errors.New("exit status 1: " + readbackSecret)
				}
				return out, err
			}
			if code, out := l.report(g, id); code != c.code {
				t.Fatalf("exit %d, want %d\n%s", code, c.code, out)
			}
			if printed == c.without {
				t.Fatal("the seeded secret was not in the command's output")
			}
			l.wantLines(id, c.want)
			l.noSecret(id)
			l.chainVerifies()
		})
	}
}

// Every reason a readback fails for is recorded, printed, and leaves the exit code of a readback that could not be made.
func TestGateReadbackRecordsEveryReason(t *testing.T) {
	refuseApplied := func(answer func(w http.ResponseWriter)) func(l *readbackLab, g gateCLI, id string) {
		return func(l *readbackLab, _ gateCLI, _ string) {
			l.answers(func(w http.ResponseWriter, r *http.Request, _ string) bool {
				if r.URL.Path != "/v1/clearances" || r.URL.Query().Get("applied") != "true" {
					return false
				}
				answer(w)
				return true
			})
		}
	}
	covered := map[string]bool{}
	for _, c := range []struct {
		reason string
		cause  func(l *readbackLab, g gateCLI, id string)
		cancel bool
		args   []string
	}{
		{reason: "inventory-missing", cause: func(l *readbackLab, g gateCLI, id string) {
			if err := os.Remove(filepath.Join(g.dir, ".clearance-gate", "changes", id+".inventory.json")); err != nil {
				t.Fatal(err)
			}
		}},
		{reason: "command-failed", cause: func(l *readbackLab, _ gateCLI, _ string) {
			l.readback = func(context.Context) ([]byte, error) { return nil, errors.New("exit status 2") }
		}},
		{reason: "output-unreadable", cause: func(l *readbackLab, _ gateCLI, _ string) {
			l.readback = func(context.Context) ([]byte, error) { return []byte("ERROR: not JSON"), nil }
		}},
		{reason: "applied-changes-unavailable", cause: refuseApplied(func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"error": "forbidden"}`)
		})},
		{reason: "applied-changes-incomplete", cause: refuseApplied(func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"changes": [], "complete": false}`)
		})},
		{reason: "timeout", args: []string{"--timeout", "2s"}, cause: func(l *readbackLab, _ gateCLI, _ string) {
			l.readback = func(ctx context.Context) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }
		}},
		{reason: "other", cancel: true},
	} {
		covered[c.reason] = true
		t.Run(c.reason, func(t *testing.T) {
			l := newReadbackLab(t, nil)
			g := l.gate()
			l.db.add("Repeatable", "", "view a", "SQL", "Pending")
			id := l.clear(g)
			l.db.apply("", "view a")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if c.cause != nil {
				c.cause(l, g, id)
			}
			if c.cancel { // the job is cancelled while the command runs
				l.readback = func(ctx context.Context) ([]byte, error) { cancel(); <-ctx.Done(); return nil, ctx.Err() }
			}
			l.applied = true
			var o, e bytes.Buffer
			argv := append(append(slices.Clone(g.common), "--clearance", id, "--exit-code", "0"), c.args...)
			if code := gateReport(ctx, argv, l.deps(), &o, &e); code != exitDenied || !strings.Contains(e.String(), "readback:") {
				t.Fatalf("exit %d\n%s\n%s", code, o.String(), e.String())
			}
			if strings.Contains(e.String(), "warning") {
				t.Errorf("the record was not taken:\n%s", e.String())
			}
			rs := l.readbacks(id)
			if len(rs) != 1 {
				t.Fatalf("%d deploy.readback records, want one\n%s", len(rs), e.String())
			}
			rb := rs[0]["readback"].(map[string]any)
			if _, has := rb["values"]; has || rb["status"] != "failed" || rb["reason"] != c.reason {
				t.Errorf("the record: %v", rb)
			}
			line := "not checked: the readback failed (" + c.reason + ")"
			l.wantLines(id, map[string]string{"/type": line, "/filepath": line})
			l.chainVerifies()
		})
	}
	for _, r := range client.ReadbackReasons {
		if !covered[r] {
			t.Errorf("no test causes the reason %s", r)
		}
	}
}

// A run that ends between the outcome and the readback leaves no record, and the packet says there is none.
func TestGateReadbackThatNeverRanIsNotOnRecord(t *testing.T) {
	l := newReadbackLab(t, nil)
	g := l.gate()
	l.db.add("Repeatable", "", "view a", "SQL", "Pending")
	id := l.clear(g)
	l.db.apply("", "view a")
	l.readback = func(context.Context) ([]byte, error) { panic("killed") }
	func() {
		defer func() {
			if recover() != "killed" {
				t.Fatal("the run was not ended at the readback")
			}
		}()
		l.report(g, id)
	}()
	if ans := clearanceOf(t, l.url, id); ans.Outcome == nil || !ans.Outcome.Applied {
		t.Fatalf("the outcome was not recorded before the run ended: %+v", ans)
	}
	if n := len(l.readbacks(id)); n != 0 {
		t.Fatalf("%d deploy.readback records of a readback that did not run", n)
	}
	line := "not checked: no readback is on record"
	if c := l.wantLines(id, map[string]string{"/type": line, "/filepath": line}); c.Readback != nil {
		t.Errorf("the packet has a readback: %+v", c.Readback)
	}
}

// A value a later change set is that change's: it is not in the earlier one's list, and prints as not checked there.
func TestGateReadbackLeavesOutALaterChangesValue(t *testing.T) {
	l := newReadbackLab(t, nil)
	a, b := l.gate(), l.gate()
	l.db.add("Repeatable", "", "view a", "SQL", "Pending")
	idA := l.clear(a)
	l.db.mu.Lock()
	l.db.migs[0]["type"] = "JDBC" // b is cleared to make the same view another type
	l.db.mu.Unlock()
	idB := l.clear(b)
	if idA == idB {
		t.Fatal("one change, want two")
	}
	l.db.apply("", "view a")
	run := l.db.runner()
	l.readback = func(ctx context.Context) ([]byte, error) {
		// Between a's outcome and a's readback, b is applied and reported.
		l.readback = nil
		nextSecond()
		if code, out := l.report(b, idB); code != exitCleared {
			t.Fatalf("b: exit %d\n%s", code, out)
		}
		return run(ctx, "", nil, io.Discard)
	}
	if code, out := l.report(a, idA); code != exitCleared {
		t.Fatalf("a: exit %d\n%s", code, out)
	}
	if rb := l.readbacks(idA)[0]["readback"].(map[string]any); rb["status"] != "ran" || len(rb["values"].([]any)) != 0 {
		t.Errorf("a's record lists what b set: %v", rb)
	}
	line := "not checked: not in the readback's list"
	l.wantLines(idA, map[string]string{"/type": line, "/filepath": line})
	l.wantLines(idB, map[string]string{"/type": lineChecked, "/filepath": lineChecked})
}

// A core from before the record refuses it: the gate warns, the exit code is the readback's, clean or not, and the packet
// says the values were not checked.
func TestGateReadbackWithACoreThatDoesNotKnowTheRecord(t *testing.T) {
	l := newReadbackLab(t, nil)
	refused := 0
	l.answers(func(w http.ResponseWriter, r *http.Request, body string) bool {
		if r.URL.Path != "/v1/records" || !strings.Contains(body, `"deploy.readback"`) {
			return false
		}
		refused++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"error": "kind is not one of the record kinds"}`)
		return true
	})
	for typ, want := range map[string]int{"": exitCleared, "JDBC": exitDenied} {
		g := l.gate()
		name := "view " + typ
		l.db.add("Repeatable", "", name, "SQL", "Pending")
		id := l.clear(g)
		l.db.apply(typ, name)
		before := refused
		code, out := l.report(g, id)
		if code != want || !strings.Contains(out, "warning") || !strings.Contains(out, "refused") || refused != before+1 {
			t.Errorf("applied as %q: exit %d, want %d; refused %d time(s)\n%s", typ, code, want, refused-before, out)
		}
		if (typ != "") != strings.Contains(out, "recorded a digest-mismatch exception") {
			t.Errorf("applied as %q: the exception does not follow the readback\n%s", typ, out)
		}
		line := "not checked: no readback is on record"
		l.wantLines(id, map[string]string{"/type": line, "/filepath": line})
	}
}

// A record that waited in the outbox, because the core could not be reached, and is then refused by the flush of a later
// command does not change that command's exit code.
func TestGateReadbackRefusedLaterIsAWarning(t *testing.T) {
	l := newReadbackLab(t, nil)
	var tries, refuseFrom atomic.Int64
	refuseFrom.Store(1 << 30)
	l.answers(func(w http.ResponseWriter, r *http.Request, body string) bool {
		if r.URL.Path != "/v1/records" || !strings.Contains(body, `"deploy.readback"`) {
			return false
		}
		status := http.StatusServiceUnavailable
		if tries.Add(1) >= refuseFrom.Load() {
			status = http.StatusBadRequest
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, `{"error": "no"}`)
		return true
	})
	g := l.gate()
	l.db.add("Repeatable", "", "view a", "SQL", "Pending")
	id := l.clear(g)
	l.db.apply("", "view a")
	if code, out := l.report(g, id); code != exitCleared || !strings.Contains(out, "not recorded yet; it waits in") {
		t.Fatalf("an unreachable core: exit %d\n%s", code, out)
	}
	perFlush := tries.Load() / 2 // the report's own flush, and the one after it
	if perFlush < 1 {
		t.Fatalf("%d tries", tries.Load())
	}
	// The job's next command: the flush its outcome makes still finds the core away, the next one is refused. (An apply
	// that failed has no readback of its own.)
	refuseFrom.Store(tries.Load() + perFlush + 1)
	code, out, stderr := g.run(t, gateReport, l.deps(), "--clearance", id, "--exit-code", "1")
	if code != exitCleared || !strings.Contains(stderr, "a record of what a readback checked was refused") {
		t.Fatalf("exit %d after %d tries\n%s\n%s", code, tries.Load(), out, stderr)
	}
}

// refuseExceptions answers every deploy.exception with a 400.
func (l *readbackLab) refuseExceptions() {
	l.answers(func(w http.ResponseWriter, r *http.Request, body string) bool {
		if r.URL.Path != "/v1/records" || !strings.Contains(body, `"deploy.exception"`) {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"error": "no"}`)
		return true
	})
}

// An exception the core refuses does not keep the readback's record from it: the packet still says what differs.
func TestGateReadbackIsRecordedWhenItsExceptionIsRefused(t *testing.T) {
	l := newReadbackLab(t, nil)
	g := l.gate()
	l.db.add("Repeatable", "", "view a", "SQL", "Pending")
	id := l.clear(g)
	l.db.apply("JDBC", "view a")
	l.refuseExceptions()
	if code, out := l.report(g, id); code != exitDenied || !strings.Contains(out, "refused") || strings.Contains(out, "warning") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if n := len(l.readbacks(id)); n != 1 {
		t.Fatalf("%d deploy.readback records, want one", n)
	}
	if c := l.wantLines(id, map[string]string{"/type": lineDiffers, "/filepath": lineChecked}); len(c.Exceptions) != 0 {
		t.Errorf("the refused exception is in the packet: %+v", c.Exceptions)
	}
}

// diesAfter is a job's stderr that ends the job once it has printed what.
type diesAfter struct {
	bytes.Buffer
	what string
}

func (w *diesAfter) Write(p []byte) (int, error) {
	n, _ := w.Buffer.Write(p)
	if strings.Contains(w.String(), w.what) {
		panic("killed")
	}
	return n, nil
}

// A job that dies after the exceptions and before the record leaves the exception on record, and a packet that says no
// readback is. The death is a panic, in the place of a killed process.
func TestGateThatDiesAfterItsExceptionsHasThemOnRecord(t *testing.T) {
	l := newReadbackLab(t, nil)
	g := l.gate()
	l.db.add("Repeatable", "", "view a", "SQL", "Pending")
	id := l.clear(g)
	l.db.apply("JDBC", "view a")
	l.applied = true
	func() {
		defer func() {
			if p := recover(); p != "killed" {
				t.Fatalf("the job did not die after the exception: %v", p)
			}
		}()
		gateReport(context.Background(), append(slices.Clone(g.common), "--clearance", id, "--exit-code", "0"), l.deps(), io.Discard,
			&diesAfter{what: "recorded a digest-mismatch exception"})
	}()
	if n := len(l.readbacks(id)); n != 0 {
		t.Fatalf("%d deploy.readback records of a job that died before it", n)
	}
	line := "not checked: no readback is on record"
	if c := l.wantLines(id, map[string]string{"/type": line, "/filepath": line}); len(c.Exceptions) != 1 {
		t.Errorf("the exception is not on record: %+v", c)
	}
}

// A secret field that gate.yaml maps to its value and does not list under sensitive, of an item no cleared change
// declares: a change of it is still found and named, by report (untraced-apply) and by drift, and nothing made from its
// value leaves the runner. The secret, its digests and the hashes of a map that holds one are in no request, no record,
// no file of the packet and no file of the outbox, where the exception waits first.
func TestGateAnUndeclaredSecretIsNamedWithoutItsDigest(t *testing.T) {
	const (
		plain   = "values: \"{'/type': entry.type, '/filepath': has(entry.filepath) ? entry.filepath : null}\"\n  inventory"
		byValue = "values: \"{'/type': entry.type, '/filepath': has(entry.filepath) ? entry.filepath : null, '/password': has(entry.password) ? entry.password : null}\"\n  inventory"
		addr    = "repeatable/view a#/password"
	)
	// What anybody could compute from a guess of the value: the secret's own forms, and the hash of one side of the
	// difference with a digest in it, as an exception's expected and observed are made.
	forms := secretForms(t)
	for _, prefix := range []string{"", "sha256:"} {
		b, err := canon.Canonical(map[string]any{addr: prefix + forms["the sha256 of its JSON"]})
		if err != nil {
			t.Fatal(err)
		}
		forms["the hash of a map with "+prefix+"its digest"] = canon.SHA256Hex(b)
	}
	for name, c := range map[string]struct {
		was, is any // the field's value before and after; nil: it is not there
		says    string
	}{
		"changed to the secret":   {"another", readbackSecret, addr + " its value differs"},
		"changed from the secret": {readbackSecret, "another", addr + " its value differs"},
		"appeared":                {nil, readbackSecret, addr + " expected absent, found present"},
		"gone":                    {readbackSecret, nil, addr + " expected present, found absent"},
	} {
		for _, kind := range []string{"untraced-apply", "drift"} {
			t.Run(name+" "+kind, func(t *testing.T) {
				l := newReadbackLab(t, sensitivePack(t))
				set := func(v any) {
					l.db.mu.Lock()
					defer l.db.mu.Unlock()
					delete(l.db.migs[0], "password")
					if v != nil {
						l.db.migs[0]["password"] = v
					}
				}
				l.db.add("Repeatable", "", "view a", "SQL", "Success")
				set(c.was)
				g := l.gate(plain, byValue)
				l.db.add("Repeatable", "", "view b", "SQL", "Pending")
				id := l.clear(g)
				l.db.apply("", "view b")
				find := func() (int, string) { return l.report(g, id) }
				if kind == "drift" {
					if code, out := l.report(g, id); code != exitCleared {
						t.Fatalf("report: exit %d\n%s", code, out)
					}
					find = func() (int, string) {
						code, out, stderr := g.run(t, gateDrift, l.deps())
						return code, out + stderr
					}
					if code, out := find(); code != exitCleared || !strings.Contains(out, "baseline recorded") {
						t.Fatalf("baseline: exit %d\n%s", code, out)
					}
				}
				set(c.is)

				// The core is away for the exception: it waits in the outbox.
				l.answers(func(w http.ResponseWriter, r *http.Request, body string) bool {
					if r.URL.Path != "/v1/records" || !strings.Contains(body, `"deploy.exception"`) {
						return false
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusServiceUnavailable)
					io.WriteString(w, `{"error": "no"}`)
					return true
				})
				code, out := find()
				if code != exitDenied || !strings.Contains(out, "recorded yet; it waits in") {
					t.Fatalf("the core away: exit %d\n%s", code, out)
				}
				waiting := map[string][]byte{"the command's output": []byte(out)}
				files, err := filepath.Glob(filepath.Join(g.dir, ".clearance-gate", "outbox", "*.json"))
				if err != nil {
					t.Fatal(err)
				}
				held := false
				for _, f := range files {
					b, err := os.ReadFile(f)
					if err != nil {
						t.Fatal(err)
					}
					waiting["the outbox's "+filepath.Base(f)] = b
					held = held || bytes.Contains(b, []byte(c.says))
				}
				if !held {
					t.Errorf("no file of the outbox says %q: %v", c.says, files)
				}
				noForms(t, waiting, forms)

				// The core is back: the job's next command sends what waits.
				l.answers(func(http.ResponseWriter, *http.Request, string) bool { return false })
				if code, out, stderr := g.run(t, gateReport, l.deps(), "--clearance", id, "--exit-code", "1"); code != exitCleared {
					t.Fatalf("the flush: exit %d\n%s\n%s", code, out, stderr)
				}
				var found []any
				for _, r := range l.records() {
					if x, _ := r["exception"].(map[string]any); x != nil && r["tool"] == "deploy.exception" {
						found = append(found, x["kind"], x["addresses"])
						if d, _ := x["detail"].(string); !strings.Contains(d, c.says) {
							t.Errorf("the detail: %q, want %q", d, c.says)
						}
					}
				}
				if len(found) != 2 || found[0] != kind || !slices.Equal(found[1].([]any), []any{addr}) {
					t.Errorf("the exceptions on record: %v", found)
				}
				raw, err := json.Marshal(l.records())
				if err != nil {
					t.Fatal(err)
				}
				l.rec.mu.Lock()
				sent := []byte(strings.Join(l.rec.bodies, "\n"))
				l.rec.mu.Unlock()
				noForms(t, map[string][]byte{"a record": raw, "a request body": sent}, forms)
				l.noSecret(id)
				l.chainVerifies()
			})
		}
	}
}

// A field a cleared change declares with a digest is compared and reported with both digests, by report and by drift. In
// the same drift run, the same field of an item no change declares is reported without one.
func TestGateADeclaredFieldIsReportedWithItsDigest(t *testing.T) {
	digest := func(v string) string {
		b, err := canon.Canonical(v)
		if err != nil {
			t.Fatal(err)
		}
		return "sha256:" + canon.SHA256Hex(b)
	}
	l := newReadbackLab(t, nil)
	g := l.gate()
	drift := func() (int, string) {
		code, out, stderr := g.run(t, gateDrift, l.deps())
		return code, out + stderr
	}
	l.db.add("Repeatable", "", "view a", "SQL", "Success")
	if code, out := drift(); code != exitCleared {
		t.Fatalf("baseline: exit %d\n%s", code, out)
	}
	l.db.add("Repeatable", "", "view b", "SQL", "Pending")
	id := l.clear(g)
	l.db.apply("JDBC", "view b")
	if code, out := l.report(g, id); code != exitDenied || !strings.Contains(out, "digest-mismatch") {
		t.Fatalf("report: exit %d\n%s", code, out)
	}
	want := "repeatable/view b#/type expected " + digest("SQL") + ", found " + digest("JDBC") + " (expectation set by " + id + ")"
	if n := l.rec.count(want); n != 1 {
		t.Errorf("%d requests say %q after the report, want 1", n, want)
	}
	nextSecond()
	l.db.apply("SPRING_JDBC", "view a")
	if code, out := drift(); code != exitDenied || !strings.Contains(out, "2 difference(s)") {
		t.Fatalf("drift: exit %d\n%s", code, out)
	}
	if n := l.rec.count(want); n != 2 {
		t.Errorf("%d requests say %q after the drift run, want 2", n, want)
	}
	if n := l.rec.count("repeatable/view a#/type its value differs"); n != 1 {
		t.Errorf("%d requests name the undeclared field, want 1", n)
	}
	if n := l.rec.count(strings.TrimPrefix(digest("SPRING_JDBC"), "sha256:")); n != 0 {
		t.Errorf("%d requests carry the digest of a value no change declares", n)
	}
}
