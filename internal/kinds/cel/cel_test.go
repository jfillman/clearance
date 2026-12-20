package cel_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	gocel "github.com/google/cel-go/cel"
	"github.com/google/cel-go/checker"

	"github.com/jfillman/clearance/internal/kinds/cel"
	"github.com/jfillman/clearance/internal/tfplan"
)

func eval(t *testing.T, expr string, vars map[string]any) (any, error) {
	t.Helper()
	env, err := cel.Env()
	if err != nil {
		t.Fatal(err)
	}
	ast, iss := env.Compile(expr)
	if iss.Err() != nil {
		t.Fatalf("%s: %v", expr, iss.Err())
	}
	prg, err := cel.Program(env, ast)
	if err != nil {
		t.Fatal(err)
	}
	if vars == nil {
		vars = map[string]any{}
	}
	if _, ok := vars["item"]; !ok {
		vars["item"] = map[string]any{}
	}
	if _, ok := vars["change"]; !ok {
		vars["change"] = map[string]any{}
	}
	out, _, err := prg.Eval(vars)
	if err != nil {
		return nil, err
	}
	return out.Value(), nil
}

func TestGlob(t *testing.T) {
	for expr, want := range map[string]bool{
		`glob("aws_iam_role", ["aws_iam_*"])`:       true,
		`glob("aws_s3_bucket", ["aws_iam_*", "x"])`: false,
		`glob("a", [])`:                  false,
		`glob("prod-1", ["prod-[0-9]"])`: true,
		`glob("PROD", ["prod"])`:         false, // fnmatchcase
	} {
		got, err := eval(t, expr, nil)
		if err != nil || got != want {
			t.Errorf("%s = %v, %v; want %v", expr, got, err, want)
		}
	}
}

func TestDiffPointers(t *testing.T) {
	cases := []struct {
		a, b any
		want []string
	}{
		{map[string]any{"a": int64(1)}, map[string]any{"a": int64(1)}, []string{}},
		{map[string]any{"a": int64(1), "b": "x"}, map[string]any{"a": int64(2), "b": "x"}, []string{"/a"}},
		{map[string]any{"a/b": map[string]any{"c~": true}}, map[string]any{"a/b": map[string]any{"c~": false}}, []string{"/a~1b/c~0"}},
		{map[string]any{"a": 1.0}, map[string]any{"a": int64(1)}, []string{}},
		{map[string]any{"a": []any{"x", "y"}}, map[string]any{"a": []any{"x", "z"}}, []string{"/a/1"}},
		{map[string]any{"a": []any{"x"}}, map[string]any{"a": []any{"x", "y"}}, []string{"/a"}},
		{map[string]any{"a": 1}, map[string]any{}, []string{"/a"}},
		{map[string]any{}, map[string]any{"b": 1}, []string{"/b"}},
		{"x", "y", []string{""}},
		{map[string]any{"a": "1"}, map[string]any{"a": int64(1)}, []string{"/a"}},
	}
	for i, c := range cases {
		if got := cel.DiffPointers(c.a, c.b); !reflect.DeepEqual(got, c.want) {
			t.Errorf("case %d: %v, want %v", i, got, c.want)
		}
	}
	got, err := eval(t, `diffPointers({"a": 1, "b": [1, 2]}, {"a": 2, "b": [1, 3]})`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "[/a /b/1]" {
		t.Fatalf("in CEL: %v", got)
	}
}

func TestAllUnder(t *testing.T) {
	for expr, want := range map[string]bool{
		`allUnder(["/a/b", "/a"], ["/a"])`:                                   true,
		`allUnder(["/ab"], ["/a"])`:                                          false, // whole tokens, not string prefixes
		`allUnder(["/a", "/c"], ["/a", "/b"])`:                               false,
		`allUnder([], ["/a"])`:                                               true,
		`allUnder(["/a"], [])`:                                               false,
		`allUnder(["/x/y"], [""])`:                                           true,
		`allUnder(diffPointers({"t": 1, "n": 1}, {"t": 2, "n": 1}), ["/t"])`: true,
	} {
		got, err := eval(t, expr, nil)
		if err != nil || got != want {
			t.Errorf("%s = %v, %v; want %v", expr, got, err, want)
		}
	}
}

func TestSHA256(t *testing.T) {
	const empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	for expr, want := range map[string]string{
		`sha256("")`:           empty,
		`sha256(b"")`:          empty,
		`sha256("abc")`:        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		`sha256(bytes("abc"))`: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	} {
		if got, err := eval(t, expr, nil); err != nil || got != want {
			t.Errorf("%s = %v, %v", expr, got, err)
		}
	}
}

func TestRedactKeepsStructureAndTheKeptPointers(t *testing.T) {
	in := map[string]any{"a": "secret", "b": map[string]any{"c": int64(1), "d": nil, "e": []any{"x", true}}, "k": map[string]any{"v": "kept"}}
	got := cel.Redact(in, []string{"/k", "/b/e/0"})
	want := map[string]any{"a": cel.Redacted, "b": map[string]any{"c": cel.Redacted, "d": cel.Redacted, "e": []any{"x", cel.Redacted}}, "k": map[string]any{"v": "kept"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	if !reflect.DeepEqual(in["a"], "secret") {
		t.Fatal("the input was changed")
	}
	if got := cel.Redact("x", nil); got != cel.Redacted {
		t.Fatal(got)
	}
	out, err := eval(t, `redact({"a": "s", "b": {"c": 1}}, ["/b/c"])`, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out)
	if string(b) != `{"a":"(redacted)","b":{"c":1}}` {
		t.Fatalf("%s", b)
	}
}

// The Terraform gate's own redaction fixtures: redact with the keep pointers its positional rule keeps gives the same
// bytes as internal/tfplan.Redacted.
func TestRedactMatchesTheTerraformGate(t *testing.T) {
	files, _ := filepath.Glob("../../tfplan/testdata/*.json")
	if len(files) < 5 {
		t.Fatalf("fixtures: %v", files)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		want, err := tfplan.Redacted(raw)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		keep := []string{"/format_version", "/terraform_version"}
		rcs, _ := doc["resource_changes"].([]any)
		for i, rc := range rcs {
			m, _ := rc.(map[string]any)
			for _, k := range []string{"address", "previous_address", "type", "mode", "name", "provider_name", "module_address", "action_reason"} {
				keep = append(keep, fmt.Sprintf("/resource_changes/%d/%s", i, k))
			}
			if _, ok := m["change"].(map[string]any); ok {
				keep = append(keep, fmt.Sprintf("/resource_changes/%d/change/actions", i), fmt.Sprintf("/resource_changes/%d/change/replace_paths", i))
			}
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(cel.Redact(doc, keep)); err != nil {
			t.Fatal(err)
		}
		if got := bytes.TrimRight(buf.Bytes(), "\n"); !bytes.Equal(got, want) {
			t.Errorf("%s: redact differs from the Terraform gate's:\n%s\n%s", filepath.Base(f), got, want)
		}
		if strings.Contains(string(want), "us-east-1") {
			t.Errorf("%s: fixture keeps a value", f)
		}
	}
}

func TestACostLimitStopsARunawayExpression(t *testing.T) {
	_, err := eval(t, `[1,2,3,4,5,6,7,8,9,10].all(a, [1,2,3,4,5,6,7,8,9,10].all(b, [1,2,3,4,5,6,7,8,9,10].all(c, [1,2,3,4,5,6,7,8,9,10].all(d, [1,2,3,4,5,6,7,8,9,10].all(e, [1,2,3,4,5,6,7,8,9,10].all(f, [1,2,3,4,5,6,7,8,9,10].all(g, a+b+c+d+e+f+g > 0)))))))`, nil)
	if err == nil || !strings.Contains(err.Error(), "cost") {
		t.Fatalf("want a cost-limit error, got %v", err)
	}
}

func TestLibraryFunctionsAreCosted(t *testing.T) {
	env, _ := cel.Env()
	ast, iss := env.Compile(`allUnder(["/a","/b"], ["/a"]) && glob("x", ["x"]) && size(diffPointers({"a":1},{"a":2})) == 1 && sha256("abc") != ""`)
	if iss.Err() != nil {
		t.Fatal(iss.Err())
	}
	est, err := env.EstimateCost(ast, noHints{})
	if err != nil {
		t.Fatal(err)
	}
	if est.Max == 0 || est.Max > cel.MaxCost {
		t.Fatalf("estimate %+v", est)
	}
	_ = gocel.OptTrackCost
}

type noHints struct{}

func (noHints) EstimateSize(checker.AstNode) *checker.SizeEstimate { return nil }
func (noHints) EstimateCallCost(string, string, *checker.AstNode, []checker.AstNode) *checker.CallEstimate {
	return nil
}

func TestNumbersCompareExactly(t *testing.T) {
	const two53 = int64(1) << 53
	if got := cel.DiffPointers(two53, float64(two53)); len(got) != 0 {
		t.Errorf("2^53 as int and float differ: %v", got)
	}
	if got := cel.DiffPointers(float64(two53), two53); len(got) != 0 {
		t.Errorf("2^53 as float and int differ: %v", got)
	}
	if got := cel.DiffPointers(two53+1, float64(two53)); len(got) != 1 {
		t.Errorf("2^53+1 equals the float 2^53: %v", got)
	}
	if got := cel.DiffPointers(int64(1), 1.5); len(got) != 1 {
		t.Errorf("%v", got)
	}
}

func TestLargeUnsignedValuesAreRefusedNotRounded(t *testing.T) {
	if _, err := eval(t, `diffPointers(9223372036854775808u, 9223372036854775809u)`, nil); err == nil {
		t.Fatal("two different large unsigned values were compared through float64")
	}
	if _, err := eval(t, `redact(9223372036854775809u, [""])`, nil); err == nil {
		t.Fatal("a large unsigned value was rounded")
	}
	if got, err := eval(t, `diffPointers(5u, 5)`, nil); err != nil || fmt.Sprint(got) != "[]" {
		t.Fatalf("%v %v", got, err)
	}
}

// Arguments are bounded before any work: the cost limit is charged after a call returns.
func TestLibraryCallsAreBoundedBeforeTheWork(t *testing.T) {
	half := make([]any, cel.MaxNodes/2+1)
	for i := range half {
		half[i] = "x"
	}
	change := map[string]any{"a": half, "b": half}
	for _, expr := range []string{
		`diffPointers(change.a, change.b)`,
		`redact(change.a + change.b, [])`,
	} {
		if _, err := eval(t, expr, map[string]any{"change": change}); err == nil || !strings.Contains(err.Error(), "values") {
			t.Errorf("%s: want a bound error, got %v", expr, err)
		}
	}
	long := make([]any, cel.MaxPrefixes+1)
	for i := range long {
		long[i] = "/a"
	}
	for _, expr := range []string{`allUnder(["/a"], change.p)`, `redact({"a": 1}, change.p)`} {
		if _, err := eval(t, expr, map[string]any{"change": map[string]any{"p": long}}); err == nil {
			t.Errorf("%s: a list over MaxPrefixes was taken", expr)
		}
	}
}

// No library function turns bad input into a boolean: a negated glob on a bad pattern list must not become true.
func TestBadInputIsAnErrorNeverABoolean(t *testing.T) {
	long := make([]any, cel.MaxPointers+1)
	for i := range long {
		long[i] = "x"
	}
	for name, tc := range map[string]struct {
		expr string
		vars map[string]any
	}{
		"a non-string pattern":           {`!glob("prod/db", ["prod/*", change.n])`, map[string]any{"change": map[string]any{"n": 1}}},
		"a non-list pattern":             {`!glob("prod/db", change.n)`, map[string]any{"change": map[string]any{"n": 1}}},
		"too many patterns":              {`!glob("prod/db", change.p)`, map[string]any{"change": map[string]any{"p": long}}},
		"a non-string pointer":           {`!allUnder(["/a", change.n], ["/a"])`, map[string]any{"change": map[string]any{"n": 1}}},
		"a non-string prefix":            {`!allUnder(["/a"], ["/a", change.n])`, map[string]any{"change": map[string]any{"n": 1}}},
		"too many pointers":              {`!allUnder(change.p, ["/a"])`, map[string]any{"change": map[string]any{"p": long}}},
		"a non-string keep":              {`redact({"a": 1}, ["/a", change.n]) == {}`, map[string]any{"change": map[string]any{"n": 1}}},
		"a dyn that is not a string":     {`!glob(change.n, ["*"])`, map[string]any{"change": map[string]any{"n": 1}}},
		"a dyn sha256 of the wrong type": {`sha256(change.n) == ""`, map[string]any{"change": map[string]any{"n": 1}}},
	} {
		if got, err := eval(t, tc.expr, tc.vars); err == nil {
			t.Errorf("%s: %s gave %v, not an error", name, tc.expr, got)
		}
	}
}
