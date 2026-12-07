package argosrc

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"
)

var updateGlobGolden = flag.Bool("update", false, "rewrite testdata/globparity.json")

// globParityCase is one include/exclude pattern run against one repo-relative path.
type globParityCase struct {
	Pattern string `json:"pattern"`
	Text    string `json:"text"`
	Match   bool   `json:"match"`
}

// globParityInputs is the table the parity module (internal/argosrc/globparity) runs through Argo CD 3.6's matcher
// (gobwas/glob v1.0.0). The expected results come from this module's matcher (gobwas/glob v0.2.3, the one Argo CD 3.2
// to 3.5 link), recorded in testdata/globparity.json: both versions share a module path, so one build cannot hold both.
// Add a case here, then run `go test ./internal/argosrc -run TestGlobParityGolden -update`.
var globParityInputs = [][2]string{
	// the cases of TestDirectorySourceIncludeExclude
	{"sub/*", "a.yaml"}, {"sub/*", "sub/e.yaml"}, {"sub/*", "sub/deep/f.yaml"},
	{"{a.yaml,sub/*.yaml}", "a.yaml"}, {"{a.yaml,sub/*.yaml}", "sub/e.yaml"}, {"{a.yaml,sub/*.yaml}", "sub/deep/f.yaml"}, {"{a.yaml,sub/*.yaml}", "b.yaml"},
	{"*.yaml", "a.yaml"}, {"*.yaml", "sub/e.yaml"}, {"*.yaml", "m1.yml"},
	{"sub/deep/*", "sub/deep/f.yaml"}, {"sub/deep/*", "sub/e.yaml"},
	{"*", "a.yaml"}, {"*", "sub/e.yaml"}, {"*", ""},
	// stars: no separators, so * and ** both cross a slash
	{"**", "a/b/c.yaml"}, {"**/*.yaml", "a/b/c.yaml"}, {"**/*.yaml", "c.yaml"}, {"a/**", "a/b/c.yaml"}, {"a/**", "a"},
	{"a/**/c.yaml", "a/b/c.yaml"}, {"a/**/c.yaml", "a/c.yaml"}, {"**/**", "a"}, {"***", "abc"},
	// single character
	{"?.yaml", "a.yaml"}, {"?.yaml", "ab.yaml"}, {"a?c", "a/c"}, {"a?c", "abc"}, {"?", "é"}, {"?", ""},
	// braces
	{"{a,b}.yaml", "a.yaml"}, {"{a,b}.yaml", "c.yaml"}, {"{a,b}", "ab"}, {"{a,{b,c}}.yaml", "c.yaml"}, {"{a,}", "a"}, {"{a,}", ""},
	{"{}", ""}, {"{,}", ""}, {"{a", "a"}, {"a}", "a}"}, {"{*.yaml,*.yml}", "x.yml"}, {"{a/*,b}", "a/x"}, {"{a,b", "a"},
	{"x{a,b}y{c,d}", "xbyd"},
	// character classes
	{"[abc].yaml", "b.yaml"}, {"[abc].yaml", "d.yaml"}, {"[a-c].yaml", "b.yaml"}, {"[a-c].yaml", "d.yaml"}, {"[!a-c].yaml", "d.yaml"},
	{"[!a-c].yaml", "b.yaml"}, {"[^a-c].yaml", "d.yaml"}, {"[^a-c].yaml", "b.yaml"}, {"[a-]", "-"}, {"[-a]", "-"}, {"[]a]", "]"},
	{"[a", "a"}, {"[]", ""}, {"[z-a]", "m"}, {"[a-c-e]", "d"}, {"[[:alpha:]]", "a"}, {"[a-c]*", "bxyz"}, {"[a-c]*", "dxyz"},
	{"[é]", "é"}, {"[a/b]", "/"}, {"[*]", "*"}, {"[?]", "x"},
	// escapes
	{`\*.yaml`, "*.yaml"}, {`\*.yaml`, "a.yaml"}, {`\?`, "?"}, {`\?`, "a"}, {`\{a,b\}`, "{a,b}"}, {`\{a,b\}`, "a"}, {`\[a\]`, "[a]"},
	{`\\`, `\`}, {`a\`, `a\`}, {`a\`, "a"}, {`\a`, "a"}, {`[\]]`, "]"}, {`[\-]`, "-"}, {`{a\,b,c}`, "a,b"}, {`{a\,b,c}`, "c"},
	// leading ./ (Argo CD matches against a path with no ./ prefix)
	{"./a.yaml", "a.yaml"}, {"./a.yaml", "./a.yaml"}, {"./*", "a.yaml"}, {"./*", "./a.yaml"}, {"./sub/*", "sub/e.yaml"}, {"*", "./a.yaml"},
	{"../*", "a.yaml"}, {"/a.yaml", "a.yaml"}, {"/a.yaml", "/a.yaml"},
	// literals, empty and non-ASCII
	{"", ""}, {"", "a"}, {"a.yaml", "a.yaml"}, {"a.yaml", "A.yaml"}, {"a.yaml", "axyaml"}, {"é*", "éa"}, {"*é", "aé"}, {"日本*", "日本語"}, {"?語", "日語"},
	{"a*b*c", "aXbYc"}, {"a*b*c", "abc"}, {"a*b*c", "acb"}, {"*a", "ba"}, {"*a", "ab"}, {"a*", "a"}, {"**a**", "xax"},
	// patterns that do not compile in at least one version are expected to match nothing (Argo CD logs and returns false)
	{"[", "["}, {"[a-", "a"}, {"{", "{"}, {"{{a}", "a"}, {"{a,b}}", "a}"}, {"[!", "a"}, {"[a-c", "b"}, {"{a,[b}", "a"},
}

func globParityTable() []globParityCase {
	out := make([]globParityCase, 0, len(globParityInputs))
	for _, in := range globParityInputs {
		out = append(out, globParityCase{Pattern: in[0], Text: in[1], Match: globMatch(GlobEngine35, in[0], in[1])})
	}
	return out
}

// TestGlobParityGolden records what this module's matcher (gobwas/glob v0.2.3) answers for the parity table, and fails
// when testdata/globparity.json is not that. The parity module reads the file and compares Argo CD 3.6's matcher with it.
func TestGlobParityGolden(t *testing.T) {
	got, err := json.MarshalIndent(globParityTable(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	const path = "testdata/globparity.json"
	if *updateGlobGolden {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v: run go test ./internal/argosrc -run TestGlobParityGolden -update", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is not what gobwas/glob v0.2.3 answers for the table: run go test ./internal/argosrc -run TestGlobParityGolden -update and commit it", path)
	}
}

// globEngineAnswers is the allowlist of the table's cases on which the 3.6 engine (gobwas/glob v1.0.0, the vendored
// internal/argosrc/globv1) answers differently from the 3.5 engine (v0.2.3). Each entry states the expected result of
// each engine, so a change in either fails here. They are the differences internal/argosrc/globparity finds between the
// real v1.0.0 module and the recorded v0.2.3 answers. A difference not listed fails, and so does a listed one that no
// longer differs.
var globEngineAnswers = map[string]struct {
	Want35, Want36 bool
	Reason         string
}{
	`"a/**/c.yaml" against "a/c.yaml"`: {true, false, "3.5 lets /**/ match a single slash; 3.6 needs both slashes"},
	`"?" against ""`:                   {true, false, "3.5's ? matches the empty string; 3.6 needs one character"},
	`"?語" against "日語"`:                {false, true, "3.5's ? does not match a multi-byte character before a literal suffix; 3.6's does"},
	`"{a" against "a"`:                 {true, false, "3.5 compiles an unclosed {; 3.6 rejects the pattern, which then matches nothing"},
	`"{a,b" against "a"`:               {true, false, "3.5 compiles an unclosed {; 3.6 rejects the pattern, which then matches nothing"},
	`"{{a}" against "a"`:               {true, false, "3.5 compiles an unclosed {; 3.6 rejects the pattern, which then matches nothing"},
	`"a\\" against "a"`:                {true, false, "3.5 drops a trailing backslash; 3.6 rejects the pattern, which then matches nothing"},
}

// TestGlobEnginesAgainstTheTable runs the parity table through both engines: the 3.5 engine must give the recorded
// v0.2.3 answers, and the 3.6 engine the same answers except where globEngineAnswers says otherwise.
func TestGlobEnginesAgainstTheTable(t *testing.T) {
	b, err := os.ReadFile("testdata/globparity.json")
	if err != nil {
		t.Fatal(err)
	}
	var table []globParityCase
	if err := json.Unmarshal(b, &table); err != nil || len(table) < 100 {
		t.Fatalf("the golden table: %d cases, %v", len(table), err)
	}
	seen := map[string]bool{}
	for _, c := range table {
		k := fmt.Sprintf("%q against %q", c.Pattern, c.Text)
		got35, got36 := globMatch(GlobEngine35, c.Pattern, c.Text), globMatch(GlobEngine36, c.Pattern, c.Text)
		if got35 != c.Match {
			t.Errorf("%s: the 3.5 engine says %v, recorded v0.2.3 says %v", k, got35, c.Match)
		}
		if got35 == got36 {
			continue
		}
		seen[k] = true
		a, ok := globEngineAnswers[k]
		switch {
		case !ok:
			t.Errorf("%s: 3.5 says %v, 3.6 says %v, and the case is not in the allowlist", k, got35, got36)
		case a.Want35 != got35 || a.Want36 != got36:
			t.Errorf("%s: 3.5 says %v, 3.6 says %v; the allowlist expects %v and %v", k, got35, got36, a.Want35, a.Want36)
		}
	}
	for k, a := range globEngineAnswers {
		if !seen[k] {
			t.Errorf("allowlist entry %s no longer differs: remove it", k)
		}
		if strings.TrimSpace(a.Reason) == "" {
			t.Errorf("allowlist entry %s has no reason", k)
		}
	}
}

func TestParseGlobEngine(t *testing.T) {
	for v, want := range map[string]string{"": GlobEngine35, "3.5": GlobEngine35, " 3.6 ": GlobEngine36} {
		if got, err := ParseGlobEngine(v); err != nil || got != want {
			t.Errorf("%q: %q %v", v, got, err)
		}
	}
	for _, v := range []string{"3.4", "3.7", "3", "v3.6", "latest"} {
		if _, err := ParseGlobEngine(v); err == nil {
			t.Errorf("%q was accepted", v)
		}
	}
	// Run and Work are set, so the refusal below is the engine check and not the required-options one.
	_, err := Render(context.Background(), func() Options { o := opts(t, &recorder{}); o.GlobEngine = "9"; return o }(), Request{})
	if err == nil || !strings.Contains(err.Error(), "glob engine") {
		t.Errorf("Render with an unknown engine: %v", err)
	}
}
