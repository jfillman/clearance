package argosrc

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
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
		out = append(out, globParityCase{Pattern: in[0], Text: in[1], Match: globMatch(in[0], in[1])})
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
