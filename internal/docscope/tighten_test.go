package docscope

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/pyyaml"
)

// gone is a field that is not in the file.
const gone = ""

func field(v string) string {
	if v == gone {
		return "x: 1\n"
	}
	return "x: 1\nv: " + v + "\n"
}

// The table of what a change of a tighten field is: pass, loosened, or a value the rule cannot compare.
func TestWhatATightenFieldAllows(t *testing.T) {
	const pass, loose, cannot = "", "loosened", "changed from a value this rule cannot compare"
	huge := "1" + strings.Repeat("0", 400)
	type row struct{ before, after, want string }
	for _, tc := range []struct {
		rule string
		rows []row
	}{
		{`"order":"int","default":0`, []row{
			{"2", "3", pass}, {"2", "1", loose}, {"2", "2.0", pass}, {"2.0", "0", loose}, {"2.0", "3", pass}, {"2", "1.5", loose},
			{"2.5", "2", loose}, {"2", "2.5", pass}, {"2", "true", loose}, {"2", `"2"`, loose}, {`"2"`, "3", cannot}, {`"2"`, "2", cannot},
			{"true", "2", cannot}, {"2", "null", loose}, {"2", gone, loose}, {"null", "0", pass}, {gone, "null", loose}, {gone, "1", pass},
			{"2", ".nan", loose}, {".nan", "2", cannot}, {"2", ".inf", loose}, {".inf", "2", cannot},
			{huge, strings.Repeat("9", 400), loose}, {huge, "1" + strings.Repeat("0", 399) + "1", pass}, {"2", huge, pass}, {huge, "2", loose},
			{"9007199254740993", "9007199254740992", loose}, {"9007199254740992", "9007199254740993", pass},
			{"9007199254740993", "9007199254740992.0", loose}, {"2", "{}", loose}, {"{}", "2", cannot}, {gone, "{}", loose},
		}},
		{`"order":"int"`, []row{
			{gone, "0", pass}, {"null", "0", pass}, {"2", gone, loose}, {"2", "null", loose}, {"null", gone, pass}, {`"2"`, gone, cannot},
			{gone, "null", loose}, {gone, "a", loose},
		}},
		{`"order":"int","default":2`, []row{{"5", gone, loose}, {"1", gone, pass}, {gone, "0", loose}, {"null", "0", loose}, {"2", "null", loose}}},
		{`"order":"bool","default":true`, []row{
			{"true", "false", loose}, {"false", "true", pass}, {"null", "false", loose}, {gone, "false", loose}, {"1", "false", cannot},
			{"true", "1", loose}, {"true", "null", loose}, {gone, "null", loose}, {"null", gone, pass}, {"true", gone, pass},
			{`"yes"`, "true", cannot},
		}},
		{`"order":"bool","default":false`, []row{
			{"null", "false", pass}, {gone, "false", pass}, {"true", "null", loose}, {"true", gone, loose}, {"0", "false", cannot},
		}},
		{`"order":["","merger","strict"],"default":""`, []row{
			{"strict", "merger", loose}, {"merger", "strict", pass}, {"other", "strict", cannot}, {"strict", "other", loose},
			{"null", `""`, pass}, {"strict", gone, loose},
		}},
		{`"order":"int","default":"2"`, []row{{gone, "3", cannot}, {"null", "3", cannot}, {"null", gone, pass}, {"3", gone, loose}}},
		{`"order":"int","default":null`, []row{{gone, "3", pass}, {"3", gone, loose}, {"null", "3", pass}}},
		{`"order":"int","default":1e400`, []row{{gone, "3", cannot}}},
		{`"order":"integer"`, []row{{"2", "3", cannot}, {gone, "3", loose}}},
		{`"default":1`, []row{{"2", "3", cannot}}}, // no order at all
		{`"order":[0,1,2]`, []row{{"1", "true", loose}, {"true", "2", cannot}, {"1", "2.0", pass}, {"1", "0", loose}}},
		{`"order":[false,true]`, []row{{"true", "1", loose}, {"true", "false", loose}}},
		{`"order":[null,"a"]`, []row{{"a", "null", loose}, {"null", "a", pass}, {gone, "null", pass}, {"null", gone, loose}}},
		{`"order":[null,"a"],"default":null`, []row{{"a", gone, loose}, {gone, "a", pass}}},
	} {
		c := config(t, `[{"pattern":"/v","agentScope":"tighten",`+tc.rule+`},{"pattern":"/x","agentScope":"open"}]`, proposeFinding)
		for _, r := range tc.rows {
			name := tc.rule + ": " + cut(r.before) + " -> " + cut(r.after)
			ps, err := c.Problems(t.Context(), pyyaml.NewBudget(1_000_000), file(field(r.before), field(r.after)))
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			if r.want == pass {
				if len(ps) != 0 {
					t.Errorf("%s: %+v, want none", name, ps)
				}
				continue
			}
			if len(ps) != 1 || ps[0].Rule != "GP-SCOPE-002" || ps[0].Pointer != "/v" || !strings.HasPrefix(ps[0].Message, "cicd.yaml: /v "+r.want+" (") {
				t.Errorf("%s: %+v, want %q", name, ps, r.want)
			}
		}
	}
}

func cut(s string) string {
	if s == gone {
		return "(not there)"
	}
	return s[:min(len(s), 20)]
}

func TestTheMessageOfAValueThatCannotBeCompared(t *testing.T) {
	c := config(t, `[{"pattern":"/v","agentScope":"tighten","order":"int","default":"2"}]`, proposeFinding)
	for before, want := range map[string]string{
		"v: '5'\n": "cicd.yaml: /v changed from a value this rule cannot compare ('5' -> 3)",
		"{}\n":     "cicd.yaml: /v changed from a value this rule cannot compare (unset = '2' -> 3)",
	} {
		ps, err := c.Problems(t.Context(), pyyaml.NewBudget(1_000_000), file(before, "v: 3\n"))
		if err != nil || len(ps) != 1 || ps[0].Message != want || ps[0].Hint != "tighter" {
			t.Errorf("%q: %+v %v", before, ps, err)
		}
	}
}

// Each step is checked alone, so a chain of steps that ends looser than it began has a step that is refused.
func TestNoChainOfStepsLoosensAField(t *testing.T) {
	for _, tc := range []struct {
		rule  string
		chain []string
	}{
		{`"order":"int","default":0`, []string{"2", "2.0", "0"}},
		{`"order":"int","default":0`, []string{"2", "null", "0"}},
		{`"order":"int","default":0`, []string{"2", `"2"`, "0"}},
		{`"order":"int","default":0`, []string{"2", gone, "0"}},
		{`"order":"int"`, []string{"2", gone, "0"}},
		{`"order":"int","default":5`, []string{"2", gone, "0"}},
		{`"order":"bool","default":true`, []string{"true", gone, "null", "false"}},
		{`"order":"bool","default":true`, []string{"true", "1", "false"}},
	} {
		c := config(t, `[{"pattern":"/v","agentScope":"tighten",`+tc.rule+`}]`, proposeFinding)
		refused := false
		for i := 1; i < len(tc.chain); i++ {
			f := func(v string) string {
				if v == gone {
					return "{}\n"
				}
				return "v: " + v + "\n"
			}
			refused = refused || len(rulesOf(t, c, f(tc.chain[i-1]), f(tc.chain[i]))) > 0
		}
		if !refused {
			t.Errorf("%s: %q: no step is refused", tc.rule, tc.chain)
		}
	}
}

func TestAValueNobodyTouchedIsNoChange(t *testing.T) {
	c := config(t, `[
 {"pattern":"/m/a","agentScope":"human"},
 {"pattern":"/m/l","agentScope":"human"},
 {"pattern":"/m/v","agentScope":"tighten","order":"int"},
 {"pattern":"/m","agentScope":"open"}
]`, proposeFinding)
	doc := "m: {a: .nan, l: [.nan, 1], v: .nan, x: "
	if got := rulesOf(t, c, doc+"1}\n", doc+"2}\n"); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func TestAKeyThatIsListedMoreThanOnce(t *testing.T) {
	c := config(t, `[{"pattern":"/envs","agentScope":"open"},{"pattern":"/x","agentScope":"open"}]`, proposeFinding)
	c.Keyed = []Keyed{{Rule: "TIER", At: "/envs", Key: "name", Attribute: "tier", Changed: Template{"{key} {what}", "h"},
		Protected: []any{"flight"}, ProtectedChange: Template{"{key} {what}", "h"}}}
	if err := c.Prepare(); err != nil {
		t.Fatal(err)
	}
	const (
		ground, flight = "{name: prod, tier: ground}", "{name: prod, tier: flight}"
		twice          = "TIER /envs/prod"
	)
	envs := func(items ...string) string { return "envs: [" + strings.Join(items, ", ") + "]\nx: " }
	for _, tc := range []struct{ name, before, after, want string }{
		{"a second item before it", envs(flight), envs(ground, flight), twice},
		{"a second item after it", envs(flight), envs(flight, ground), "TIER /envs/prod/tier;" + twice},
		{"the same item again", envs(flight), envs(flight, flight), twice},
		{"a new key, twice", envs(), envs(ground, ground), twice},
		{"twice already, another field changes", envs(ground, flight), envs(ground, flight), ""},
		{"twice already, an item of another key comes", envs(ground, flight), envs(ground, "{name: qa, tier: ground}", flight), ""},
		{"the first of two goes", envs(ground, flight), envs(flight), twice},
		{"the first of two goes, the other way", envs(flight, ground), envs(ground), twice},
		{"two change places", envs(flight, ground), envs(ground, flight), "TIER /envs/prod/tier;" + twice},
		{"two keys, once each", envs(ground), envs(ground, "{name: qa, tier: ground}"), ""},
	} {
		if got := strings.Join(rulesOf(t, c, tc.before+"1\n", tc.after+"2\n"), ";"); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	ps, err := c.Problems(t.Context(), pyyaml.NewBudget(1_000_000), file(envs(flight)+"1\n", envs(ground, flight)+"1\n"))
	if err != nil || len(ps) != 1 || ps[0].Message != "cicd.yaml: 'prod' is listed more than once" ||
		ps[0].Hint != "Keep one entry for each name. When the file already lists it twice, a person cleans it up." {
		t.Errorf("%+v %v", ps, err)
	}
}

func TestWhenAnItemIsCounted(t *testing.T) {
	counted := func(when Condition) *Config {
		when.Field = []string{"required"}
		c := config(t, `[{"pattern":"/flows","agentScope":"open"}]`, proposeFinding)
		c.Counted = []Counted{{Rule: "FEWER", At: "/flows", Items: "steps", Counters: []Counter{{Name: "n",
			When: []Condition{when}, Fewer: Template{"{key}: {before} -> {after}", "h"}}}}}
		if err := c.Prepare(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, tc := range []struct {
		name          string
		when          Condition
		before, after string
		want          string
	}{
		{"a null does not count", Condition{IsNot: false}, "{n: a, required: true}, {n: b, required: null}", "{n: b, required: null}", "ci: 1 -> 0"},
		{"a null that goes is none less", Condition{IsNot: false}, "{n: a, required: true}, {n: b, required: null}", "{n: a, required: true}", ""},
		{"a missing one counts", Condition{IsNot: false}, "{n: a}", "", "ci: 1 -> 0"},
		{"a null comes", Condition{IsNot: false}, "{n: a, required: true}", "{n: a, required: null}", "ci: 1 -> 0"},
		{"false does not count", Condition{IsNot: false}, "{n: a}", "{n: a, required: false}", "ci: 1 -> 0"},
		{"0 is not false", Condition{IsNot: false}, "{n: a, required: 0}", "", "ci: 1 -> 0"},
		{"2.0 is 2", Condition{IsNot: 2}, "{n: a, required: 2.0}", "", ""},
		{"3 is not 2", Condition{IsNot: 2}, "{n: a, required: 3}", "", "ci: 1 -> 0"},
		{"a list and the same list", Condition{IsNot: []any{"a"}}, "{n: a, required: [a]}", "", ""},
		{"a list and another list", Condition{IsNot: []any{"a"}}, "{n: a, required: [b]}", "", "ci: 1 -> 0"},
		{"equals: true becomes 1", Condition{Equals: true}, "{n: a, required: true}", "{n: a, required: 1}", "ci: 1 -> 0"},
		{"equals: 2 becomes 2.0", Condition{Equals: 2}, "{n: a, required: 2}", "{n: a, required: 2.0}", ""},
		{"equals: a missing one does not count", Condition{Equals: true}, "{n: a}", "", ""},
	} {
		ps, err := counted(tc.when).Problems(t.Context(), pyyaml.NewBudget(1_000_000), file("flows: {ci: {steps: ["+tc.before+"]}}\n", "flows: {ci: {steps: ["+tc.after+"]}}\n"))
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, p := range ps {
			got += strings.TrimPrefix(p.Message, "cicd.yaml: ")
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
