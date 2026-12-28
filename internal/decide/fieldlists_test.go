package decide_test

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/decide"
	"github.com/jfillman/clearance/internal/decide/decidetest"
)

type sent map[string]any

// fieldListCall is the answer to a pull request call of an agent with these field lists.
func fieldListCall(t *testing.T, e *decide.Engine, deny, allow []string, files ...any) *decide.EvaluationResponse {
	t.Helper()
	list := func(l []string) string {
		b, err := json.Marshal(append([]string{}, l...))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	body := strings.Replace(base, `"field_deny":["/release"],"field_allow":[]`, `"field_deny":`+list(deny)+`,"field_allow":`+list(allow), 1)
	args, err := json.Marshal(map[string]any{"repo": "jfillman/gitops-x", "branch": "b", "title": "t", "files": files})
	if err != nil {
		t.Fatal(err)
	}
	return e.Decide(t.Context(), mustDecode(t, sprintf(body, string(args), "repo.pr.open_upper")))
}

func values(before, content string) sent {
	return sent{"path": "values.yaml", "before": before, "content": content}
}

func fresh(path, content string) sent { return sent{"path": path, "content": content} }

const (
	oneContainer = "spec:\n  containers:\n  - {name: a, image: x}\n"
	secured      = "{name: b, image: y, securityContext: {privileged: true}}"
)

var fieldListCases = []struct {
	name        string
	deny, allow []string
	file        any
	refused     bool
}{
	{"the denied field changes", host, nil, values("spec: {hostNetwork: false}", "spec: {hostNetwork: true}"), true},
	{"another field changes", host, nil, values("spec: {a: 1, hostNetwork: false}", "spec: {a: 2, hostNetwork: false}"), false},
	{"the denied field is added", host, nil, values("spec: {a: 1}", "spec: {a: 1, hostNetwork: true}"), true},
	{"a denied parent is added", []string{"/spec"}, nil, values("x: 1", "x: 1\nspec: {hostNetwork: true}"), true},
	{"the parent is added with the field", host, nil, values("x: 1", "x: 1\nspec: {hostNetwork: true}"), true},
	{"the parent is removed with the field", host, nil, values("x: 1\nspec: {hostNetwork: false}", "x: 1"), true},
	{"the parent was null", host, nil, values("x: 1\nspec:\n", "x: 1\nspec: {hostNetwork: true}"), true},
	{"the parent was an empty map", host, nil, values("x: 1\nspec: {}\n", "x: 1\nspec: {hostNetwork: true}"), true},
	{"a field is added to a list entry", inList, nil, values(oneContainer, "spec:\n  containers:\n  - "+secured+"\n"), true},
	{"a list entry is added with the field", inList, nil, values(oneContainer, oneContainer+"  - "+secured+"\n"), true},
	{"a list entry goes, another gets the field", inList, nil, values("spec: {containers: [{name: a}, {name: b}]}", "spec: {containers: ["+secured+"]}"), true},
	{"no before", host, nil, fresh("values.yaml", "spec: {hostNetwork: true}"), true},
	{"a new file with the field", host, nil, values("", "spec: {hostNetwork: true}"), true},
	{"two documents, the field changes", host, nil, values("a: 1\n---\nspec: {hostNetwork: false}\n", "a: 1\n---\nspec: {hostNetwork: true}\n"), true},
	{"allow list: the parent is added", nil, []string{"/x"}, values("x: 1", "x: 1\nspec: {hostNetwork: true}"), true},
	{"allow list: a list entry is added", nil, []string{"/spec/containers/*/image"}, values(oneContainer, oneContainer+"  - {image: y}\n"), true},
	{"allow list: no before", nil, []string{"/x"}, fresh("values.yaml", "spec: {hostNetwork: true}"), true},
	{"allow list: two documents", nil, []string{"/a"}, values("a: 1\n---\nspec: {hostNetwork: false}\n", "a: 1\n---\nspec: {hostNetwork: true}\n"), true},

	{"a new file without the field", host, nil, values("", "spec: {replicas: 1}"), false},
	{"a map becomes a list with the field", steps, nil, values("ci: {steps: [{name: a}]}", "ci: [{name: a, cluster: x}]"), true},
	{"a map with the field becomes a list", steps, nil, values("ci: {steps: [{name: a, cluster: x}]}", "ci: [{name: a}]"), true},
	{"a list becomes a map with the field", steps, nil, values("ci: [{name: a}]", "ci: {steps: [{name: a, cluster: x}]}"), true},
	{"a map becomes a list without the field", steps, nil, values("ci: {steps: [{name: a}]}", "ci: [{name: a}]"), false},
	{"a number becomes a bool", host, nil, values("spec: {hostNetwork: 1}", "spec: {hostNetwork: true}"), true},
	{"a bool becomes a number", host, nil, values("spec: {hostNetwork: false}", "spec: {hostNetwork: 0}"), true},
	{"a number becomes a bool in a list", []string{"/ports"}, nil, values("ports: [1]", "ports: [true]"), true},
	{"the same number written another way", host, nil, values("spec: {hostNetwork: 1}", "spec: {hostNetwork: 1.0}"), false},
	{"allow list: a number becomes a bool", nil, []string{"/x"}, values("a: 1", "a: true"), true},
	{"a list entry is added without the field", inList, nil, values(oneContainer, oneContainer+"  - {name: b}\n"), false},
	{"an entry with the field moves", inList, nil, values("spec: {containers: ["+secured+", {name: a}]}", "spec: {containers: [{name: a}, "+secured+"]}"), true},
	{"an entry is added behind one with the field", inList, nil, values("spec: {containers: ["+secured+"]}", "spec: {containers: ["+secured+", {name: a}]}"), false},
	{"the file is emptied", host, nil, values("spec: {hostNetwork: false}", ""), true},
	{"the file becomes a single value", host, nil, values("spec: {hostNetwork: false}", "x"), true},
	{"a single value", host, nil, values("x", "y"), false},
	{"two documents, nothing denied", host, nil, values("a: 1\n---\nb: 1\n", "a: 1\n---\nb: 2\n"), false},
	{"a document with the field is added", host, nil, values("a: 1\n", "a: 1\n---\nspec: {hostNetwork: true}\n"), true},
	{"content does not parse", host, nil, values("a: 1", "a: {{ .Values.a }}\n  b"), true},
	{"before does not parse", host, nil, values("a: {{ .Values.a }}\n  b", "a: 1"), true},
	{"before is a number", host, nil, sent{"path": "values.yaml", "before": 1, "content": "a: 1"}, true},
	{"content is an object", host, nil, sent{"path": "values.yaml", "before": "a: 1", "content": sent{"a": 1}}, true},
	{"a .YML file without before", host, nil, fresh("deploy/Values.YML", "a: 1"), true},
	{"a .json file without before", host, nil, fresh("a.json", "{}"), true},
	{"a .json file with the field", host, nil, sent{"path": "a.json", "before": "{}", "content": `{"spec":{"hostNetwork":true}}`}, true},
	{"another name, YAML content with the field", host, nil, fresh("values.txt", "spec: {hostNetwork: true}"), true},
	{"another name, YAML content without the field", host, nil, fresh("values.txt", "spec: {a: 1}"), false},
	{"another name, content is no YAML", host, []string{"/x"}, fresh("main.go", "package main\n\nfunc main() { x := []int{1} }\n"), false},
	{"a readme that reads as a map", host, []string{"/x"}, fresh("README.md", "Note: x"), false},
	{"allow list: a new file with that field only", nil, []string{"/x"}, values("", "x: 1"), false},
	{"allow list: a new file with another field", nil, []string{"/x"}, values("", "x: 1\ny: 1"), true},
	{"allow list: a comment becomes that field", nil, []string{"/x"}, values("# empty\n", "x: 1"), false},
	{"both lists: the denied part of an allowed field", host, []string{"/spec"}, values("a: 1", "a: 1\nspec: {hostNetwork: true}"), true},
}

var (
	host   = []string{"/spec/hostNetwork"}
	inList = []string{"/spec/containers/*/securityContext"}
	steps  = []string{"/*/steps/*/cluster", "/*/*/cluster"}
)

// An agent's field lists hold for every file of a pull request call: also when the field comes or goes with the part around
// it, and a YAML or JSON file that cannot be compared is refused.
func TestFieldListsCompareEveryFile(t *testing.T) {
	e := engine(t)
	for _, c := range fieldListCases {
		t.Run(c.name, func(t *testing.T) {
			r := fieldListCall(t, e, c.deny, c.allow, c.file)
			want := ""
			if c.refused {
				want = "R020"
			}
			if r.Decision == c.refused || r.Context.Rule != want {
				t.Errorf("allowed %v by %q (%s); want rule %q", r.Decision, r.Context.Rule, r.Context.Message, want)
			}
		})
	}
	r := fieldListCall(t, e, host, nil, values("a: 1", "a: 2"), fresh("b.yaml", "a: 1"))
	if r.Context.Rule != "R020" || !strings.Contains(r.Context.Hint, "send `before`") {
		t.Errorf("one file of two without before: rule %q, hint %q", r.Context.Rule, r.Context.Hint)
	}
	if r := fieldListCall(t, e, host, nil, values("a: 1", "a: 2"), "values.yaml"); r.Context.Rule != "R020" {
		t.Errorf("an entry that is no object beside a good one: rule %q", r.Context.Rule)
	}
}

func TestNoFieldListReadsNoFile(t *testing.T) {
	e := engine(t)
	for _, c := range fieldListCases {
		if r := fieldListCall(t, e, nil, nil, c.file); !r.Decision {
			t.Errorf("%s: refused by %s", c.name, r.Context.Rule)
		}
	}
}

// A small text can stand for a very large document (aliases). It is refused, not walked, whatever the file is called.
func TestFieldListsStayBounded(t *testing.T) {
	e := engine(t)
	var b strings.Builder
	b.WriteString("a0: &a0 [1, 1, 1, 1, 1, 1, 1, 1, 1, 1]\n")
	for i := 1; i < 9; i++ {
		p, n := string(rune('0'+i-1)), string(rune('0'+i))
		b.WriteString("a" + n + ": &a" + n + " [" + strings.TrimSuffix(strings.Repeat("*a"+p+", ", 10), ", ") + "]\n")
	}
	for _, name := range []string{"values.yaml", "values.txt"} {
		r := fieldListCall(t, e, host, nil, sent{"path": name, "before": "", "content": b.String()})
		if r.Decision || r.Context.Rule != "R000" {
			t.Errorf("%s: allowed %v by %q", name, r.Decision, r.Context.Rule)
		}
	}
}

// aliased is a short YAML document that stands for more than 10,000 values: a list of ten, and lists of ten aliases of it.
const aliased = "a: &a [1, 1, 1, 1, 1, 1, 1, 1, 1, 1]\n" +
	"b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\n" +
	"c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n" +
	"d: [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\n"

// The documents of one text share one bound: each may be small enough and all of them together too large.
func TestFieldListsBoundAllDocumentsOfAText(t *testing.T) {
	e := engine(t)
	many := strings.Repeat("---\n"+aliased, 40)
	for _, name := range []string{"values.yaml", "values.txt"} {
		for field, f := range map[string]sent{
			"before":  {"path": name, "before": many, "content": "a: 1"},
			"content": {"path": name, "before": "", "content": many},
		} {
			if r := fieldListCall(t, e, host, nil, f); r.Decision || r.Context.Rule != "R000" {
				t.Errorf("%s, %s: allowed %v by %q", name, field, r.Decision, r.Context.Rule)
			}
		}
	}
	few := strings.Repeat("---\n"+aliased, 3)
	if r := fieldListCall(t, e, host, nil, values(few, few+"---\nx: 1\n")); !r.Decision {
		t.Errorf("a few documents: refused by %q (%s)", r.Context.Rule, r.Context.Message)
	}
}

// The files of one call share a budget: each may be small enough and all of them together too large.
func TestFilesOfACallShareABudget(t *testing.T) {
	e := engine(t)
	text := strings.Repeat("---\n"+aliased, 10)
	call := func(n int) []any {
		var files []any
		for i := range n {
			files = append(files, sent{"path": "f" + strconv.Itoa(i) + ".yaml", "before": text, "content": text})
		}
		return files
	}
	if r := fieldListCall(t, e, host, nil, call(2)...); !r.Decision {
		t.Errorf("two files: refused by %q (%s)", r.Context.Rule, r.Context.Message)
	}
	if r := fieldListCall(t, e, host, nil, call(5)...); r.Decision || r.Context.Rule != "R000" {
		t.Errorf("five files: allowed %v by %q", r.Decision, r.Context.Rule)
	}
}

// The name of a field repeats the keys above it, so a short text can stand for very long names: they have a bound of their own.
func TestFieldListsBoundTheNamesOfFields(t *testing.T) {
	e := engine(t)
	under := func(keys int, text string) string {
		var b strings.Builder
		for i := range keys {
			b.WriteString(strings.Repeat(" ", i) + strings.Repeat("k", 1000) + ":\n")
		}
		for l := range strings.Lines(text) {
			b.WriteString(strings.Repeat(" ", keys) + l)
		}
		return b.String()
	}
	other := strings.ReplaceAll(aliased, "1", "2")
	for name, l := range map[string]struct{ deny, allow []string }{"deny": {host, nil}, "allow": {nil, []string{"/x"}}} {
		if r := fieldListCall(t, e, l.deny, l.allow, values(under(20, aliased), under(20, other))); r.Decision || r.Context.Rule != "R000" {
			t.Errorf("%s list, long names: allowed %v by %q", name, r.Decision, r.Context.Rule)
		}
		if r := fieldListCall(t, e, l.deny, l.allow, values("", under(20, aliased))); name == "deny" && r.Context.Rule != "R000" {
			t.Errorf("%s list, long names in a new file: %q", name, r.Context.Rule)
		}
	}
	// The files of one call share that bound: one of them fits, and several together do not.
	long := func(n int) []any {
		var files []any
		for i := range n {
			files = append(files, sent{"path": "f" + strconv.Itoa(i) + ".yaml", "before": under(2, aliased), "content": under(2, other)})
		}
		return files
	}
	if r := fieldListCall(t, e, host, nil, long(1)...); !r.Decision {
		t.Errorf("one file with long names: refused by %q (%s)", r.Context.Rule, r.Context.Message)
	}
	if r := fieldListCall(t, e, host, nil, long(4)...); r.Decision || r.Context.Rule != "R000" {
		t.Errorf("four files with long names: allowed %v by %q", r.Decision, r.Context.Rule)
	}
	// A large ordinary file in which every value changes.
	var before, after strings.Builder
	for i := range 15000 {
		n := strconv.Itoa(i)
		before.WriteString("service-" + n + ": {image: {repository: registry.example.com/app, tag: v1}, replicas: 1}\n")
		after.WriteString("service-" + n + ": {image: {repository: registry.example.com/web, tag: v2}, replicas: 2}\n")
	}
	if r := fieldListCall(t, e, host, []string{"/*"}, values(before.String(), after.String())); !r.Decision {
		t.Errorf("a large ordinary file: refused by %q (%s)", r.Context.Rule, r.Context.Message)
	}
}

// The corpus' calls that a field list refuses carry the count that this engine makes of their files.
func TestCorpusFieldViolations(t *testing.T) {
	data, err := os.ReadFile("../../testdata/golden/corpus.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	core, err := decide.New(decide.Options{Environments: decidetest.Environments()})
	if err != nil {
		t.Fatal(err)
	}
	engines := map[string]*decide.Engine{"": core, "sample": decidetest.Engine(t)}
	n := 0
	for i, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var rec struct {
			Kind       string
			Packs      []string
			Python     struct{ Rule string }
			Request    json.RawMessage
			Activation struct {
				Ctx struct {
					FieldViolations int `json:"field_violations"`
				}
			}
		}
		if !strings.Contains(l, `"R020"`) {
			continue
		}
		if err := json.Unmarshal([]byte(l), &rec); err != nil || rec.Kind != "tool.call" || rec.Python.Rule != "R020" {
			continue
		}
		n++
		got, err := engines[strings.Join(rec.Packs, ",")].FieldViolations(mustDecode(t, string(rec.Request)))
		if want := rec.Activation.Ctx.FieldViolations; err != nil || got != want {
			t.Errorf("corpus line %d: field_violations %d, the engine counts %d (%v)", i+1, want, got, err)
		}
	}
	if n == 0 {
		t.Error("no corpus line is refused by a field list")
	}
}
