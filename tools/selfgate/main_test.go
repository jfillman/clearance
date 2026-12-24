package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/definitions/deftest"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/pycompat"
	"go.yaml.in/yaml/v3"
)

const head = "0123456789abcdef0123456789abcdef01234567"
const base = "89abcdef0123456789abcdef0123456789abcdef"

func pr(login, typ string) prDoc {
	var p prDoc
	p.Number, p.User = 7, user{login, typ}
	p.Head.SHA, p.Base.SHA, p.Base.Ref = head, base, "main"
	return p
}

func commit(msg string) commitDoc {
	var c commitDoc
	c.SHA = head
	c.Commit.Message = msg
	return c
}

func policyFile(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../.github/clearance/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// classify runs the request through the core's own parser and classifier.
func classify(t *testing.T, body map[string]any) gate.Classification {
	t.Helper()
	raw, _ := json.Marshal(body)
	v, err := pycompat.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req, err := gate.ParseRequest(v)
	if err != nil {
		t.Fatalf("the core refuses the request: %v", err)
	}
	cl, err := gate.Classify(req, gate.DefaultPolicy(), deftest.Tools(), nil)
	if err != nil {
		t.Fatalf("the core refuses the policy: %v", err)
	}
	return cl
}

func files(names ...string) []fileDoc {
	var fs []fileDoc
	for _, n := range names {
		fs = append(fs, fileDoc{Filename: n, SHA: "abc" + n, Status: "modified", Additions: 3, Deletions: 1})
	}
	return fs
}

func TestAnAgentWrittenChangeUnderInternalGateIsTierTwo(t *testing.T) {
	f := &facts{PR: pr("erin", "User"), Files: files("internal/gate/policy.go", "docs/x.md"),
		Commits: []commitDoc{commit("gate: tighten\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>")}}
	body, a, err := buildRequest(f, policyFile(t), "jfillman/Clearance", "self-gate")
	if err != nil {
		t.Fatal(err)
	}
	if a.Kind != "agent" || a.Agent != "claude-opus-5-5" || a.AgentName != "Claude Opus 5.5" {
		t.Fatalf("author %+v", a)
	}
	if body["agent"] != "claude-opus-5-5" || body["proposerKind"] != "agent" || body["proposer"] != "user:erin" || body["repo"] != "jfillman/clearance" {
		t.Fatalf("body %v", body)
	}
	if _, has := body["policy"].(map[string]any)["agentWritten"]; has {
		t.Fatal("agentWritten was sent to the core")
	}
	cl := classify(t, body)
	if cl.Tier != 2 {
		t.Fatalf("tier %d, reasons %+v", cl.Tier, cl.Reasons)
	}
}

func TestTheSameChangeByAHumanIsNotRaisedByTheAgentRule(t *testing.T) {
	f := &facts{PR: pr("erin", "User"), Files: files("internal/gate/policy.go"),
		Commits: []commitDoc{commit("gate: tighten\n\nCo-Authored-By: Jane Roe <jane@example.com>")}}
	body, a, err := buildRequest(f, policyFile(t), "jfillman/clearance", "self-gate")
	if err != nil {
		t.Fatal(err)
	}
	if a.Kind != "human" || a.Agent != "" || body["proposerKind"] != "person" {
		t.Fatalf("a person's Co-Authored-By is not an agent: %+v", a)
	}
	if _, has := body["agent"]; has {
		t.Fatal("a human's change carries an agent")
	}
	if cl := classify(t, body); cl.Tier > 1 {
		// ci is pending in this fixture, so a tier 1 change would read 2; the agent rule must not be the reason.
		for _, r := range cl.Reasons {
			if r.Rule == "path:tier2" {
				t.Fatalf("the agent-only path rule applied to a human: %+v", cl.Reasons)
			}
		}
	}
}

func TestWorkflowEditsAreTierThreeForAnyAuthor(t *testing.T) {
	f := &facts{PR: pr("erin", "User"), Files: files(".github/workflows/self-gate.yaml")}
	body, _, err := buildRequest(f, policyFile(t), "jfillman/clearance", "self-gate")
	if err != nil {
		t.Fatal(err)
	}
	if cl := classify(t, body); cl.Tier != 3 {
		t.Fatalf("tier %d, %+v", cl.Tier, cl.Reasons)
	}
}

func TestTrailerParsing(t *testing.T) {
	cases := []struct {
		msg  string
		want []string
	}{
		{"x\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>", []string{"Claude Opus 5.5"}},
		{"x\r\n\r\nco-authored-by: Claude Sonnet 5.5 <noreply@anthropic.com>\r\n", []string{"Claude Sonnet 5.5"}},
		{"x\n\nSigned-off-by: A <a@b.c>\nCo-Authored-By: Codex <noreply@openai.com>", []string{"Codex"}},
		// Not trailers: in the body (not the last paragraph), a person, or the wrong address.
		{"Co-Authored-By: Claude <noreply@anthropic.com>\n\nmore text", nil},
		{"x\n\nCo-Authored-By: Jane <jane@example.com>", nil},
		{"x\n\nCo-Authored-By: Claude Opus 5.5 <someone@example.com>", nil},
		{"just a subject", nil},
	}
	for _, c := range cases {
		if got := trailerAgents(c.msg); strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%q: got %q want %q", c.msg, got, c.want)
		}
	}
}

func TestTheNameIsCleanedAndBounded(t *testing.T) {
	got := trailerAgents("x\n\nCo-Authored-By: Claude `rm -rf` | **Opus** [x](y)\u0007 5.5 <noreply@anthropic.com>")
	if len(got) != 1 || strings.ContainsAny(got[0], "`|*[]\a") {
		t.Fatalf("%q", got)
	}
	if s := agentSlug("Claude Opus 5.5"); s != "claude-opus-5-5" {
		t.Fatal(s)
	}
	if s := agentSlug("!!!"); s != "" {
		t.Fatal(s)
	}
}

func TestTheMostNamedAgentIsTheAuthor(t *testing.T) {
	cs := []commitDoc{
		commit("a\n\nCo-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"),
		commit("b\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"),
		commit("c\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"),
	}
	d, s, all := pickAgent(cs)
	if d != "Claude Opus 5.5" || s != "claude-opus-5-5" || len(all) != 2 {
		t.Fatal(d, s, all)
	}
}

func TestReviewersAndCI(t *testing.T) {
	f := &facts{PR: pr("erin", "User")}
	f.Reviews = []reviewDoc{
		{user{"sam", "User"}, "APPROVED"},
		{user{"kim", "User"}, "APPROVED"},
		{user{"kim", "User"}, "CHANGES_REQUESTED"}, // the last decision stands
		{user{"erin", "User"}, "APPROVED"},         // never the opener
		{user{"lee", "User"}, "APPROVED"},
		{user{"lee", "User"}, "COMMENTED"}, // a comment does not withdraw an approval
	}
	var rabbit, ci, mine checkRunDoc
	rabbit.Name, rabbit.Status, rabbit.Conclusion, rabbit.App.Slug = "CodeRabbit", "completed", "success", "coderabbitai"
	ci.Name, ci.Status, ci.Conclusion, ci.App.Slug = "go", "completed", "success", "github-actions"
	mine.Name, mine.Status, mine.App.Slug = "self-gate-job", "in_progress", "github-actions"
	f.Checks = []checkRunDoc{rabbit, ci, mine}
	ign := map[string]bool{"self-gate": true, "self-gate-job": true}
	if got := strings.Join(reviewersOf(f, ign), ","); got != "bot:coderabbitai,user:lee,user:sam" {
		t.Fatal(got)
	}
	if got := ciOf(f.Checks, ign); got != "pass" {
		t.Fatal(got)
	}
	if got := ciOf(f.Checks, nil); got != "pending" {
		t.Fatal(got)
	}
	ci.Conclusion = "failure"
	if got := ciOf([]checkRunDoc{ci}, ign); got != "fail" {
		t.Fatal(got)
	}
	if got := ciOf(nil, ign); got != "pending" {
		t.Fatal(got)
	}
}

func TestABotOpenedChangeIsASystemChange(t *testing.T) {
	f := &facts{PR: pr("dependabot[bot]", "Bot"), Files: files("go.mod")}
	body, a, err := buildRequest(f, policyFile(t), "jfillman/clearance", "self-gate")
	if err != nil {
		t.Fatal(err)
	}
	if a.Kind != "bot" || body["proposerKind"] != "system" || body["proposer"] != "user:dependabot[bot]" {
		t.Fatalf("%+v %v", a, body)
	}
	classify(t, body)
}

func TestTheDigestBindsTheContentAndNotTheOrder(t *testing.T) {
	a := treeDigest(files("a", "b"), head)
	b := treeDigest(files("b", "a"), head)
	c := treeDigest(files("a", "c"), head)
	if a != b || a == c || gate.Unbound(a) || gate.Unbound(treeDigest(nil, head)) {
		t.Fatal(a, b, c)
	}
}

func TestEnvNames(t *testing.T) {
	for in, want := range map[string]string{"main": "main", "Release/1.x": "release-1-x", "///": "main"} {
		if got := envOf(in); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
}

func TestAPolicyThatLoosensIsRefusedByTheCoreNotHere(t *testing.T) {
	f := &facts{PR: pr("erin", "User"), Files: files("a")}
	body, _, err := buildRequest(f, []byte("tiers:\n  \"1\": {paths: [\"x\"]}\n"), "o/r", "self-gate")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(body)
	v, _ := pycompat.Decode(bytes.NewReader(raw))
	req, perr := gate.ParseRequest(v)
	if perr != nil {
		t.Fatal(perr)
	}
	if _, err := gate.Classify(req, gate.DefaultPolicy(), deftest.Tools(), nil); err == nil {
		t.Fatal("the core accepted a tier 1 policy")
	}
	if _, _, err := buildRequest(f, []byte("agentWritten: {bogus: 1}\n"), "o/r", "self-gate"); err == nil {
		// agentWritten only counts for agents; a human's file with a bad block is not read.
		t.Log("not read for a human")
	}
	if _, err := policyOf([]byte("agentWritten: {bogus: 1}\n"), true); err == nil {
		t.Fatal("an unknown agentWritten key was accepted")
	}
}

func TestPagedFactsAreRead(t *testing.T) {
	dir := t.TempDir()
	w := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w("pr.json", `{"number":7,"user":{"login":"erin","type":"User"},"head":{"sha":"`+head+`"},"base":{"sha":"`+base+`","ref":"main"}}`)
	w("files.json", `[[{"filename":"a","sha":"1","status":"added"}],[{"filename":"b","sha":"2","status":"added"}]]`)
	w("commits.json", `[[{"sha":"1","commit":{"message":"m"}}]]`)
	w("reviews.json", `[[]]`)
	w("checks.json", `[{"total_count":1,"check_runs":[{"name":"go","status":"completed","conclusion":"success","app":{"slug":"github-actions"}}]},{"total_count":0,"check_runs":[]}]`)
	f, err := loadFacts(dir)
	if err != nil || len(f.Files) != 2 || len(f.Commits) != 1 || len(f.Checks) != 1 || f.PR.Number != 7 {
		t.Fatalf("%v %+v", err, f)
	}
	w("files.json", `[{"filename":"a"},{"filename":"b"}]`) // a flat array is one page of items
	if f, err = loadFacts(dir); err != nil || len(f.Files) != 2 {
		t.Fatalf("%v %+v", err, f)
	}
	w("files.json", ``)
	if _, err = loadFacts(dir); err == nil {
		t.Fatal("an empty file was read")
	}
}

func writeRecords(t *testing.T, dir string, lines ...string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "evidence", "records.jsonl"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestTheCheckIsNeutralAndNamesTheAuthorInTheBundle(t *testing.T) {
	out, pk := t.TempDir(), t.TempDir()
	writeRecords(t, pk, `{"tool":"deploy.request","agent":"claude-opus-5-5","change":{"id":"ch-1"}}`)
	a := &author{Kind: "agent", Login: "erin", Agent: "claude-opus-5-5", AgentName: "Claude Opus 5.5", Reviewers: []string{"user:sam"}, CI: "pending", Paths: 2}
	resp := &response{ID: "ch-1", Tier: 2, PolicyRef: "clearance.yaml@sha256:ab", Reasons: []reason{{"internal/gate/x.go", "path:tier2", 2}, {"a`b|c", "x", 0}}}
	if err := reportDecided(out, head, "https://example.test/run/1", resp, a, pk, 2, "self-gate-evidence-7"); err != nil {
		t.Fatal(err)
	}
	var c checkRun
	raw, _ := os.ReadFile(filepath.Join(out, "check.json"))
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if c.Name != "self-gate" || c.Conclusion != "neutral" || c.Status != "completed" || c.HeadSHA != head {
		t.Fatalf("%+v", c)
	}
	s := c.Output.Summary
	for _, want := range []string{"**Tier 2**", "Claude Opus 5.5", "user:sam", "names the author agent", "`internal/gate/x.go`", "nothing failed"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "CHECK THE BUNDLE") || strings.Contains(s, "a`b|c") {
		t.Errorf("summary:\n%s", s)
	}
}

func TestABundleThatDoesNotNameTheAuthorIsSaidSo(t *testing.T) {
	pk := t.TempDir()
	writeRecords(t, pk, `{"tool":"deploy.request","agent":null,"change":{"id":"ch-1"}}`)
	resp := &response{ID: "ch-1"}
	if note, ok := bundleNote(pk, resp, &author{Kind: "agent", Agent: "claude-opus-5-5"}); ok || !strings.Contains(note, "no agent") {
		t.Fatal(note, ok)
	}
	if note, ok := bundleNote(pk, resp, &author{Kind: "human", Login: "erin"}); !ok || !strings.Contains(note, "human") {
		t.Fatal(note, ok)
	}
	if _, ok := bundleNote(pk, &response{ID: "ch-2"}, &author{}); ok {
		t.Fatal("another change's record counted")
	}
	if _, ok := bundleNote(t.TempDir(), resp, &author{}); ok {
		t.Fatal("no records counted")
	}
	if _, ok := verifyWords(1); ok {
		t.Fatal("exit 1 is a failure")
	}
}

func TestUndecidedIsStillNeutral(t *testing.T) {
	out := t.TempDir()
	var so, se bytes.Buffer
	if code := run([]string{"report", "-out", out, "-head", head, "-undecided", "kind failed\nto start"}, &so, &se); code != 0 {
		t.Fatal(code, se.String())
	}
	var c checkRun
	raw, _ := os.ReadFile(filepath.Join(out, "check.json"))
	_ = json.Unmarshal(raw, &c)
	if c.Conclusion != "neutral" || !strings.Contains(c.Output.Summary, "kind failed to start") {
		t.Fatalf("%+v", c)
	}
}

func TestRequestAndReportEndToEnd(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	w := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w("pr.json", `{"number":7,"user":{"login":"erin","type":"User"},"head":{"sha":"`+head+`"},"base":{"sha":"`+base+`","ref":"main"}}`)
	w("files.json", `[[{"filename":"docs/a.md","sha":"1","status":"added","additions":4}]]`)
	w("commits.json", `[[{"sha":"1","commit":{"message":"docs\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"}}]]`)
	w("reviews.json", `[[]]`)
	w("checks.json", `[{"check_runs":[]}]`)
	var so, se bytes.Buffer
	if code := run([]string{"request", "-facts", dir, "-policy", "../../.github/clearance/policy.yaml", "-repo", "jfillman/clearance", "-out", out}, &so, &se); code != 0 {
		t.Fatal(code, se.String())
	}
	var body map[string]any
	raw, _ := os.ReadFile(filepath.Join(out, "request.json"))
	if err := json.Unmarshal(raw, &body); err != nil || body["agent"] != "claude-opus-5-5" {
		t.Fatal(err, body)
	}
	resp := `{"id":"ch-1","tier":2,"reasons":[],"state":"holding"}`
	if err := os.WriteFile(filepath.Join(out, "response.json"), []byte(resp), 0o644); err != nil {
		t.Fatal(err)
	}
	pk := t.TempDir()
	writeRecords(t, pk, `{"tool":"deploy.request","agent":"claude-opus-5-5","change":{"id":"ch-1"}}`)
	if code := run([]string{"report", "-out", out, "-head", head, "-response", filepath.Join(out, "response.json"), "-packet", pk, "-verify-exit", "0", "-artifact", "a"}, &so, &se); code != 0 {
		t.Fatal(code, se.String())
	}
	if _, err := os.Stat(filepath.Join(out, "check.json")); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"bogus"}, &so, &se); code != 2 {
		t.Fatal(code)
	}
}

func TestManyTierZeroReasonsAreCounted(t *testing.T) {
	out := t.TempDir()
	resp := &response{ID: "ch-1", Tier: 2, Reasons: []reason{{"internal/gate/x.go", "path:tier2", 2}}}
	for i := 0; i < 30; i++ {
		resp.Reasons = append(resp.Reasons, reason{"docs/p.md", "non-runtime", 0})
	}
	if err := reportDecided(out, head, "", resp, &author{Kind: "human", Login: "erin", CI: "pending"}, t.TempDir(), 0, "a"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(out, "summary.md"))
	s := string(raw)
	if !strings.Contains(s, "(30 more, tier 0)") || strings.Count(s, "docs/p.md") != 0 || !strings.Contains(s, "`internal/gate/x.go`") {
		t.Fatal(s)
	}
	if !strings.Contains(s, "CHECK THE BUNDLE") { // no records in an empty packet
		t.Fatal(s)
	}
}

func TestTheGatesOwnScriptsAreTierThree(t *testing.T) {
	for _, p := range []string{"tools/retry.sh", "tools/install-kind.sh", "tools/chart-install-test/postgres.yaml"} {
		f := &facts{PR: pr("erin", "User"), Files: files(p)}
		body, _, err := buildRequest(f, policyFile(t), "jfillman/clearance", "self-gate")
		if err != nil {
			t.Fatal(err)
		}
		if cl := classify(t, body); cl.Tier != 3 {
			t.Fatalf("%s: tier %d, %+v", p, cl.Tier, cl.Reasons)
		}
	}
}

func TestAShortListIsNoDecision(t *testing.T) {
	f := &facts{PR: pr("erin", "User"), Files: files("docs/x.md")}
	f.PR.ChangedFiles = 3001
	if _, _, err := buildRequest(f, policyFile(t), "jfillman/clearance", "self-gate"); err == nil {
		t.Fatal("files: want an error")
	}
	f = &facts{PR: pr("erin", "User"), Files: files("docs/x.md")}
	f.PR.ChangedFiles, f.PR.Commits = 1, 251
	if _, _, err := buildRequest(f, policyFile(t), "jfillman/clearance", "self-gate"); err == nil {
		t.Fatal("commits: want an error")
	}
}

func TestTableCellsEscapePipesAndOverflowIsNotTierZero(t *testing.T) {
	out := t.TempDir()
	resp := &response{ID: "ch-1", Tier: 2, Reasons: []reason{{"a|b.go", "path:tier2", 2}}}
	for i := 0; i < 40; i++ {
		resp.Reasons = append(resp.Reasons, reason{"internal/gate/y.go", "path:tier2", 2})
	}
	if err := reportDecided(out, head, "", resp, &author{Kind: "bot", Login: "bot", CI: "pending"}, t.TempDir(), 0, "a"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(out, "summary.md"))
	s := string(raw)
	if !strings.Contains(s, "`a\\|b.go`") || strings.Contains(s, "tier 0)") || !strings.Contains(s, "(1 more that raise the tier") {
		t.Fatal(s)
	}
}

// AN-4: the packet was built in the same second as the registration and its window (to is exclusive, in whole seconds)
// left the record out. A bundle with no records, or none of this change, is never a clean tier.
func TestABundleWithoutThisChangesRecordIsNotACleanTier(t *testing.T) {
	const verifyFailed = "Checks:\n  [FAIL] records: hashes and chain links: 1 problem(s) in 0 records\n      - the packet carries no records\n\nFAILED: the packet does not verify.\n"
	resp := &response{ID: "ch-1", Tier: 2}
	a := &author{Kind: "human", Login: "erin", CI: "pending"}
	for name, lines := range map[string][]string{
		"empty":          {},
		"another change": {`{"tool":"deploy.request","agent":null,"change":{"id":"ch-2"}}`},
	} {
		t.Run(name, func(t *testing.T) {
			out, pk := t.TempDir(), t.TempDir()
			if len(lines) == 0 {
				if err := os.MkdirAll(filepath.Join(pk, "evidence"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(pk, "evidence", "records.jsonl"), nil, 0o644); err != nil {
					t.Fatal(err)
				}
			} else {
				writeRecords(t, pk, lines...)
			}
			if err := os.WriteFile(filepath.Join(out, "verify.txt"), []byte(verifyFailed), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := reportDecided(out, head, "", resp, a, pk, 1, "a"); err != nil {
				t.Fatal(err)
			}
			var c checkRun
			raw, _ := os.ReadFile(filepath.Join(out, "check.json"))
			if err := json.Unmarshal(raw, &c); err != nil {
				t.Fatal(err)
			}
			if c.Conclusion != "neutral" || !strings.HasPrefix(c.Output.Title, "evidence did not verify") {
				t.Fatalf("%+v", c)
			}
			for _, want := range []string{"the packet carries no records", "CHECK THE BUNDLE", "no deploy.request record of change"} {
				if !strings.Contains(c.Output.Summary, want) {
					t.Errorf("summary lacks %q:\n%s", want, c.Output.Summary)
				}
			}
		})
	}
}

func TestAVerifiedBundleKeepsTheTierTitle(t *testing.T) {
	out, pk := t.TempDir(), t.TempDir()
	writeRecords(t, pk, `{"tool":"deploy.request","agent":null,"change":{"id":"ch-1"}}`)
	if err := reportDecided(out, head, "", &response{ID: "ch-1", Tier: 1}, &author{Kind: "human", Login: "erin", CI: "pending"}, pk, 2, "a"); err != nil {
		t.Fatal(err)
	}
	var c checkRun
	raw, _ := os.ReadFile(filepath.Join(out, "check.json"))
	_ = json.Unmarshal(raw, &c)
	if !strings.HasPrefix(c.Output.Title, "tier 1") {
		t.Fatalf("%q", c.Output.Title)
	}
}

// clearance#575: a title or body edit (an `edited` event with no base change) is skipped by the job's `if`, so it must
// not share the pull request's concurrency group, where it would cancel a real run still deciding and do nothing itself.
// The group gives exactly those events a group of their own, keyed by the run, and the job skips exactly those events.
func TestAnEditRunCannotCancelTheGate(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "self-gate.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		Concurrency struct {
			Group            string `yaml:"group"`
			CancelInProgress bool   `yaml:"cancel-in-progress"`
		} `yaml:"concurrency"`
		Jobs map[string]struct {
			If string `yaml:"if"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(b, &wf); err != nil {
		t.Fatal(err)
	}
	const noop = "github.event.action == 'edited' && github.event.changes.base == null"
	const skip = "github.event.action != 'edited' || github.event.changes.base != null"
	g := wf.Concurrency.Group
	if !wf.Concurrency.CancelInProgress || !strings.HasPrefix(g, "self-gate-${{ github.event.pull_request.number }}") {
		t.Fatalf("the pull request's group changed: %q", g)
	}
	if !strings.Contains(g, "("+noop+") && format('-noop-{0}', github.run_id)") {
		t.Errorf("an edit run shares the pull request's group: %q", g)
	}
	if job, ok := wf.Jobs["self-gate-job"]; !ok || !strings.Contains(job.If, "("+skip+")") {
		t.Errorf("the job no longer skips exactly the edit runs the group sets apart: %q", job.If)
	}
}
