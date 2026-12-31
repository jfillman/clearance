package docscope

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/pyyaml"
)

// rules is the shape of a Glidepath contract's scope.rules at contract version 2: a new Flight environment's cluster is
// propose (only when added), an existing one's is human, the rest of an environment entry is open.
const rules = `[
 {"pattern":"/secrets","agentScope":"human"},
 {"pattern":"/deploy/environments/*/cluster","agentScope":"propose","proposeOn":["added"]},
 {"pattern":"/deploy/environments/*/production","agentScope":"propose","proposeOn":["added"],"why":"w"},
 {"pattern":"/deploy/environments/*/chart","agentScope":"human"},
 {"pattern":"/deploy/environments","agentScope":"open"},
 {"pattern":"/build","agentScope":"open"}
]`

func config(t *testing.T, ruleJSON string, propose Finding) *Config {
	t.Helper()
	pr, err := ParseRules([]byte(ruleJSON))
	if err != nil {
		t.Fatal(err)
	}
	c := &Config{File: "cicd.yaml", Rules: pr,
		WholeFile: Finding{"GP-SCOPE-001", "send yaml"}, Human: Finding{"GP-SCOPE-001", "ask a human"},
		Loosened: Finding{"GP-SCOPE-002", "tighter"}, Propose: propose}
	if err := c.Prepare(); err != nil {
		t.Fatal(err)
	}
	return c
}

func file(before, content string) []any {
	m := pycompat.NewMap(3)
	m.Set("path", "cicd.yaml")
	m.Set("before", before)
	m.Set("content", content)
	return []any{m}
}

var proposeFinding = Finding{"GP-SCOPE-004", "use glidepath.cicd.propose, which marks the PR for a person to merge"}

const base = "deploy:\n  environments:\n    - {name: dev, tier: ground}\n    - {name: prod, tier: flight, cluster: hangar-prod, production: true}\n"

func rulesOf(t *testing.T, c *Config, before, content string) []string {
	t.Helper()
	ps, err := c.Problems(t.Context(), pyyaml.NewBudget(1_000_000), file(before, content))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range ps {
		out = append(out, p.Rule+" "+p.Pointer)
	}
	return out
}

func TestAProposeFieldOnANewEnvironmentIsRefusedHereWithItsOwnRule(t *testing.T) {
	c := config(t, rules, proposeFinding)
	head := base + "    - {name: staging, tier: flight, cluster: hangar-prod}\n"
	got := rulesOf(t, c, base, head)
	if strings.Join(got, ";") != "GP-SCOPE-004 /deploy/environments/staging/cluster" {
		t.Fatalf("%v", got)
	}
	ps, _ := c.Problems(t.Context(), pyyaml.NewBudget(1_000_000), file(base, head))
	if !strings.Contains(ps[0].Message, "a propose field, which needs a person to merge") || ps[0].Hint != proposeFinding.Hint {
		t.Fatalf("%+v", ps[0])
	}
}

func TestProposeOnAddedLeavesAChangedOrRemovedFieldHuman(t *testing.T) {
	c := config(t, rules, proposeFinding)
	changed := strings.Replace(base, "cluster: hangar-prod", "cluster: other", 1)
	if got := rulesOf(t, c, base, changed); strings.Join(got, ";") != "GP-SCOPE-001 /deploy/environments/prod/cluster" {
		t.Fatalf("changed cluster: %v", got)
	}
	removed := strings.Replace(base, ", production: true", "", 1)
	if got := rulesOf(t, c, base, removed); strings.Join(got, ";") != "GP-SCOPE-001 /deploy/environments/prod/production" {
		t.Fatalf("removed production: %v", got)
	}
}

func TestAProposeRuleWithoutProposeOnCoversEveryKind(t *testing.T) {
	c := config(t, `[{"pattern":"/x","agentScope":"propose"},{"pattern":"/y","agentScope":"open"}]`, proposeFinding)
	for _, tc := range []struct{ before, after string }{{"y: 1\n", "y: 1\nx: 1\n"}, {"x: 1\n", "x: 2\n"}, {"x: 1\n", "y: 1\n"}} {
		got := rulesOf(t, c, tc.before, tc.after)
		if len(got) < 1 || !strings.HasPrefix(got[0], "GP-SCOPE-004 /x") {
			t.Fatalf("%q -> %q: %v", tc.before, tc.after, got)
		}
	}
}

func TestOpenAndHumanFieldsAreUnchangedByTheNewClass(t *testing.T) {
	c := config(t, rules, proposeFinding)
	if got := rulesOf(t, c, base, strings.Replace(base, "{name: dev, tier: ground}", "{name: dev, tier: ground}\n    - {name: qa, tier: ground}", 1)); len(got) != 0 {
		t.Fatalf("a Ground environment is open: %v", got)
	}
	if got := rulesOf(t, c, "build: {a: 1}\n", "build: {a: 1}\nsecrets: [{name: x}]\n"); len(got) != 1 || !strings.HasPrefix(got[0], "GP-SCOPE-001 /secrets") {
		t.Fatalf("%v", got)
	}
}

func TestAProposeRuleNeedsTheDocumentsProposeFinding(t *testing.T) {
	pr, err := ParseRules([]byte(rules))
	if err != nil {
		t.Fatal(err)
	}
	c := &Config{File: "cicd.yaml", Rules: pr, WholeFile: Finding{"A", "h"}, Human: Finding{"A", "h"}, Loosened: Finding{"B", "h"}}
	if err := c.Prepare(); err == nil || !strings.Contains(err.Error(), "propose finding") {
		t.Fatalf("%v", err)
	}
}

func TestParseRulesRefusesWhatItDoesNotKnow(t *testing.T) {
	for _, bad := range []string{
		`[{"pattern":"/x","agentScope":"propse"}]`,
		`[{"pattern":"/x","agentScope":"propose","proposeOn":["created"]}]`,
		`[{"pattern":"/x","agentScope":"open","proposeOn":["added"]}]`,
	} {
		if _, err := ParseRules([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// Every way in which a human field comes or goes is found at the field, not only at the part around it.
func TestAHumanFieldIsFoundInWhatCameOrWent(t *testing.T) {
	c := config(t, `[
 {"pattern":"/spec/hostNetwork","agentScope":"human"},
 {"pattern":"/spec/containers/*/securityContext","agentScope":"human"},
 {"pattern":"/spec","agentScope":"open"},
 {"pattern":"/x","agentScope":"open"}
]`, proposeFinding)
	const (
		host    = "GP-SCOPE-001 /spec/hostNetwork"
		secured = "securityContext: {privileged: true}"
		inList  = "/securityContext/privileged"
	)
	for _, tc := range []struct{ name, before, content, want string }{
		{"the field changes", "spec: {hostNetwork: false}", "spec: {hostNetwork: true}", host},
		{"an open field changes", "spec: {a: 1}", "spec: {a: 2}", ""},
		{"the parent is added", "x: 1", "x: 1\nspec: {hostNetwork: true}", host},
		{"the parent is removed", "x: 1\nspec: {hostNetwork: false}", "x: 1", host},
		{"the parent was null", "x: 1\nspec:\n", "x: 1\nspec: {hostNetwork: true}", host},
		{"the parent becomes null", "x: 1\nspec: {hostNetwork: false}\n", "x: 1\nspec:\n", host},
		{"the parent was a string", "x: 1\nspec: s\n", "x: 1\nspec: {hostNetwork: true}", host},
		{"the parent was an empty map", "x: 1\nspec: {}\n", "x: 1\nspec: {hostNetwork: true}", host},
		{"null becomes an open field", "x: 1\nspec:\n", "x: 1\nspec: {a: 1}", ""},
		{"the list was null", "spec:\n  containers:\n", "spec: {containers: [{name: a, " + secured + "}]}", "GP-SCOPE-001 /spec/containers/a" + inList},
		{"a named entry is added", "spec: {containers: [{name: a}]}", "spec: {containers: [{name: a}, {name: b, " + secured + "}]}", "GP-SCOPE-001 /spec/containers/b" + inList},
		{"an unnamed entry is added", "spec: {containers: [{i: a}]}", "spec: {containers: [{i: a}, {i: b, " + secured + "}]}", "GP-SCOPE-001 /spec/containers/1" + inList},
		{"an entry was null", "spec: {containers: [null]}", "spec: {containers: [{i: b, " + secured + "}]}", "GP-SCOPE-001 /spec/containers/0" + inList},
		{"entries change places", "spec: {containers: [{name: a, " + secured + "}, {name: b}]}", "spec: {containers: [{name: b}, {name: a, " + secured + "}]}", ""},
		{"a new file", "", "spec: {hostNetwork: true}", host},
		{"two documents", "x: 1\n---\nx: 1\n", "x: 1\n---\nx: 2\n", "GP-SCOPE-001 "},
	} {
		if got := strings.Join(rulesOf(t, c, tc.before, tc.content), ";"); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestAFileWithoutBeforeIsRefusedWhole(t *testing.T) {
	c := config(t, rules, proposeFinding)
	for _, name := range []string{"left out", "null"} {
		m := pycompat.NewMap(3)
		m.Set("path", "cicd.yaml")
		if name == "null" {
			m.Set("before", nil)
		}
		m.Set("content", "build: {a: 1}\n")
		ps, err := c.Problems(t.Context(), pyyaml.NewBudget(1_000_000), []any{m})
		if err != nil || len(ps) != 1 || ps[0].Rule != "GP-SCOPE-001" || !strings.Contains(ps[0].Message, "no `before` was sent") {
			t.Errorf("%s: %+v %v", name, ps, err)
		}
	}
}

// A value of another type is compared field by field on both sides: a flow may be a map with steps or a plain list of them.
func TestAChangeOfTypeIsComparedFieldByField(t *testing.T) {
	c := config(t, `[
 {"pattern":"/pipelines/*/steps/*/cluster","agentScope":"human"},
 {"pattern":"/pipelines/*/*/cluster","agentScope":"human"},
 {"pattern":"/pipelines/*/steps/*/required","agentScope":"tighten","order":"bool","default":true},
 {"pattern":"/pipelines/*/*/required","agentScope":"tighten","order":"bool","default":true},
 {"pattern":"/pipelines","agentScope":"open"}
]`, proposeFinding)
	for _, tc := range []struct{ name, before, content, want string }{
		{"map to list, a cluster comes", "pipelines: {ci: {steps: [{name: a}]}}", "pipelines: {ci: [{name: a, cluster: x}]}", "GP-SCOPE-001 /pipelines/ci/a/cluster"},
		{"map to list, a cluster goes", "pipelines: {ci: {steps: [{name: a, cluster: x}]}}", "pipelines: {ci: [{name: a}]}", "GP-SCOPE-001 /pipelines/ci/steps/a/cluster"},
		{"list to map, a cluster comes", "pipelines: {ci: [{name: a}]}", "pipelines: {ci: {steps: [{name: a, cluster: x}]}}", "GP-SCOPE-001 /pipelines/ci/steps/a/cluster"},
		{"map to list, a step is not required", "pipelines: {ci: {steps: [{name: a}]}}", "pipelines: {ci: [{name: a, required: false}]}", "GP-SCOPE-002 /pipelines/ci/a/required"},
		{"map to list, nothing else", "pipelines: {ci: {steps: [{name: a}]}}", "pipelines: {ci: [{name: a}]}", ""},
		{"unnamed list to null, a cluster goes", "pipelines: {ci: [{i: a}, {i: b, cluster: x}]}", "pipelines: {ci: null}", "GP-SCOPE-001 /pipelines/ci/-1/cluster"},
		{"list to map, nothing else", "pipelines: {ci: [{name: a}]}", "pipelines: {ci: {steps: [{name: a}]}}", ""},
	} {
		if got := strings.Join(rulesOf(t, c, tc.before, tc.content), ";"); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The program that opens the pull request writes content as the whole file, so an operation on the old content is refused.
func TestAFileWithAnOperationIsRefusedWhole(t *testing.T) {
	c := config(t, rules, proposeFinding)
	for _, op := range []any{"merge-patch", "create", nil} {
		files := file("build: {a: 1}\n", "build: {a: 2}\n")
		files[0].(*pycompat.Map).Set("op", op)
		ps, err := c.Problems(t.Context(), pyyaml.NewBudget(1_000_000), files)
		if err != nil || len(ps) != 1 || ps[0].Rule != "GP-SCOPE-001" || ps[0].Message != "cicd.yaml: `op` is not supported: send the file's whole new content" {
			t.Errorf("op %v: %+v %v", op, ps, err)
		}
	}
}

// A changed field is named with all the keys above it, so a short file can stand for a very long list of findings.
func TestTheTextOfTheFindingsIsBounded(t *testing.T) {
	c := config(t, rules, proposeFinding)
	doc := func(v string, levels int) string {
		s := strings.Repeat("k", 1000) + ":\n a0: &a0 [" + strings.Repeat(v+",", 9) + v + "]\n"
		for i := 1; i < levels; i++ {
			a := "*a" + strconv.Itoa(i-1)
			s += " a" + strconv.Itoa(i) + ": &a" + strconv.Itoa(i) + " [" + strings.Repeat(a+",", 9) + a + "]\n"
		}
		return s
	}
	if ps, err := c.Problems(t.Context(), pyyaml.NewBudget(1_000_000), file(doc("1", 2), doc("2", 2))); err != nil || len(ps) != 110 {
		t.Errorf("a short list: %d findings, %v", len(ps), err)
	}
	var ve *pyyaml.ValueError
	if ps, err := c.Problems(t.Context(), pyyaml.NewBudget(1_000_000), file(doc("1", 5), doc("2", 5))); !errors.As(err, &ve) {
		t.Errorf("a list that is too long: %d findings, %v", len(ps), err)
	}
	var many []any
	for range 400 {
		many = append(many, file(doc("1", 3), doc("2", 3))...)
	}
	if ps, err := c.Problems(t.Context(), pyyaml.NewBudget(1_000_000), many); !errors.As(err, &ve) {
		t.Errorf("many entries for one file: %d findings, %v", len(ps), err)
	}
}

// Every file of a call counts, also one that is refused before it is read.
func TestTheFilesOfACallShareABudget(t *testing.T) {
	c := config(t, rules, proposeFinding)
	m := pycompat.NewMap(2)
	m.Set("path", "cicd.yaml")
	m.Set("content", "build: {a: 1}\n")
	files := []any{m, m, m}
	if ps, err := c.Problems(t.Context(), pyyaml.NewBudget(3), files); err != nil || len(ps) != 3 {
		t.Errorf("within the budget: %d findings, %v", len(ps), err)
	}
	var ve *pyyaml.ValueError
	if ps, err := c.Problems(t.Context(), pyyaml.NewBudget(2), files); !errors.As(err, &ve) {
		t.Errorf("past the budget: %d findings, %v", len(ps), err)
	}
}

// A finding shows the value whole, and aliases can make a short text stand for a very long one.
func TestAValueThatIsShownIsBounded(t *testing.T) {
	c := config(t, `[{"pattern":"/order","agentScope":"tighten","order":["a","b"]},{"pattern":"/v","agentScope":"open"}]`, proposeFinding)
	text := func(n int) string {
		return "v: &v " + strings.Repeat("x", 1000) + "\norder: [" + strings.Repeat("*v,", n) + "*v]\n"
	}
	if ps, err := c.Problems(t.Context(), pyyaml.NewBudget(1_000_000), file("order: b\n", text(10))); err != nil || len(ps) == 0 {
		t.Errorf("a short value: %v, %v", ps, err)
	}
	var ve *pyyaml.ValueError
	if ps, err := c.Problems(t.Context(), pyyaml.NewBudget(1_000_000), file("order: b\n", text(50000))); !errors.As(err, &ve) {
		t.Errorf("a long value: %d findings, %v", len(ps), err)
	}
}

// `1` and `true` are two values in a file: one that becomes the other is a change in the fields, the list entries and the invariants.
func TestANumberThatBecomesABoolIsAChange(t *testing.T) {
	c := config(t, `[
 {"pattern":"/secrets","agentScope":"human"},
 {"pattern":"/list","agentScope":"human"},
 {"pattern":"/envs","agentScope":"open"}
]`, proposeFinding)
	c.Keyed = []Keyed{{Rule: "TIER", At: "/envs", Key: "name", Attribute: "tier", Changed: Template{"{key} {what}", "h"},
		Protected: []any{"flight"}, ProtectedChange: Template{"{key} {what}", "h"}}}
	if err := c.Prepare(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, before, content, want string }{
		{"a field", "secrets: {a: 1}", "secrets: {a: true}", "GP-SCOPE-001 /secrets/a"},
		{"a field, back", "secrets: {a: false}", "secrets: {a: 0}", "GP-SCOPE-001 /secrets/a"},
		{"a field, 1 and 1.0", "secrets: {a: 1}", "secrets: {a: 1.0}", ""},
		{"a list entry", "list: [1, 2]", "list: [true, 2]", "GP-SCOPE-001 /list/0"},
		{"the attribute", "envs: [{name: a, tier: 1}]", "envs: [{name: a, tier: true}]", "TIER /envs/a/tier"},
		{"a protected item", "envs: [{name: a, tier: flight, required: 1}]", "envs: [{name: a, tier: flight, required: true}]", "TIER /envs/a"},
		{"a protected item, the same", "envs: [{name: a, tier: flight, required: 1}]", "envs: [{name: a, tier: flight, required: 1}]", ""},
		{"an item that is not protected", "envs: [{name: a, tier: ground, required: 1}]", "envs: [{name: a, tier: ground, required: true}]", ""},
	} {
		if got := strings.Join(rulesOf(t, c, tc.before, tc.content), ";"); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
