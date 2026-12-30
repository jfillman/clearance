package pyyaml

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/pycompat"
)

// kind is "ok", "YAMLError" (*Error) or "ValueError" (*ValueError): the two failure classes callers tell apart.
func kind(err error) string {
	var ye *Error
	var ve *ValueError
	switch {
	case err == nil:
		return "ok"
	case errors.As(err, &ye):
		return "YAMLError"
	case errors.As(err, &ve):
		return "ValueError"
	}
	return "other: " + err.Error()
}

// TestCompatibilityQuirks: each row is what PyYAML's yaml.safe_load gives (value as repr, or the failure class).
func TestCompatibilityQuirks(t *testing.T) {
	for _, c := range []struct{ doc, repr, fail string }{
		// YAML 1.1 scalars
		{"0755", "493", ""}, {"0o7", "'0o7'", ""}, {"1:30", "90", ""}, {"+1_000", "1000", ""}, {"0x1F", "31", ""}, {"-0b101", "-5", ""},
		{"0_", "0", ""}, {"- 08", "['08']", ""}, {"- 09.5", "[9.5]", ""},
		{"123456789012345678901234567890", "123456789012345678901234567890", ""},
		{"1e3", "'1e3'", ""}, {"1.0e+3", "1000.0", ""}, {"1_0.5", "10.5", ""}, {"-.inf", "-inf", ""}, {".nan", "nan", ""}, {"190:20:30.15", "685230.15", ""},
		{"yes", "True", ""}, {"No", "False", ""}, {"- on\n- OFF\n- 'yes'", "[True, False, 'yes']", ""}, {"~", "None", ""}, {"Null", "None", ""}, {"", "None", ""},
		{"2001-12-14", "datetime.date(2001, 12, 14)", ""},
		// failures that are not YAML errors: the caller must fail closed
		{"0b_", "", "ValueError"}, {"0x_", "", "ValueError"}, {"2001-02-30", "", "ValueError"}, {"2001-13-01", "", "ValueError"},
		{"2001-12-14 25:00:00", "", "ValueError"}, {"2001-12-14 21:59:43 +25:00", "", "ValueError"}, {"0000-01-01", "", "ValueError"},
		{"!!int abc", "", "ValueError"}, {"!!bool foo", "", "ValueError"}, {"!!float x", "", "ValueError"}, {"!!timestamp nope", "", "ValueError"},
		// keys
		{"a: 1\na: 2", "{'a': 2}", ""},             // a duplicate key: the last wins, as PyYAML
		{"1: a\ntrue: b", "{1: 'b'}", ""},          // True == 1 in Python
		{"1: a\n1.0: b", "{1: 'b'}", ""},           // 1.0 == 1
		{"1: a\n'1': b", "{1: 'a', '1': 'b'}", ""}, // a string is another key
		{"? [1]\n: x", "", "YAMLError"},            // a list cannot be a key
		{"? {a: 1}\n: x", "", "YAMLError"},
		// merge keys
		{"<<: {a: 1}", "{'a': 1}", ""},
		{"a: &x {b: 1}\nc: {<<: *x, b: 2}", "{'a': {'b': 1}, 'c': {'b': 2}}", ""}, // own keys win
		{"m: {<<: [{a: 1},{a: 2, b: 3}]}", "{'m': {'a': 1, 'b': 3}}", ""},         // the earlier source wins
		{"'<<': 1", "{'<<': 1}", ""},                                              // a quoted << is a plain key
		{"<<: 1", "", "YAMLError"}, {"a: {<<: 5}", "", "YAMLError"}, {"m: {<<: [1]}", "", "YAMLError"},
		// tags: only the core ones construct
		{"!!str 123", "'123'", ""}, {"!!int '5'", "5", ""}, {"!!float 1", "1.0", ""}, {"!!null x", "None", ""},
		{"!!python/object:os.system x", "", "YAMLError"}, {"!!python/name:os.system x", "", "YAMLError"},
		{"!!set {a}", "", "YAMLError"}, {"!!binary aGk=", "", "YAMLError"}, {"!foo x", "", "YAMLError"}, {"a: !foo [1]", "", "YAMLError"},
		{"!!seq {a: 1}", "", "YAMLError"}, {"!!map [1]", "", "YAMLError"}, {"- !!omap [a]", "", "YAMLError"},
		// anchors and aliases
		{"a: &x [1, 2]\nb: *x", "{'a': [1, 2], 'b': [1, 2]}", ""},
		{"a: *nope", "", "YAMLError"}, {"- &a 1\n- *a\n- *a", "[1, 1, 1]", ""},
		// syntax
		{"a: [", "", "YAMLError"}, {"\t- x", "", "YAMLError"}, {"a: 'unterminated", "", "YAMLError"}, {"---\na\n---\nb", "", "YAMLError"},
		{"a: b: c", "", "YAMLError"}, {"- a\nb: c", "", "YAMLError"},
	} {
		v, err := SafeLoad(c.doc)
		want := "ok"
		if c.fail != "" {
			want = c.fail
		}
		if got := kind(err); got != want {
			t.Errorf("SafeLoad(%q): %s (%v), want %s", c.doc, got, err, want)
			continue
		}
		if c.fail == "" {
			if got := pycompat.Repr(v); got != c.repr {
				t.Errorf("SafeLoad(%q) = %s, want %s", c.doc, got, c.repr)
			}
		} else if v != nil {
			t.Errorf("SafeLoad(%q) returned %v with its error", c.doc, v)
		}
	}
}

func TestIntegersBeyondInt64AreBigAndExact(t *testing.T) {
	v, err := SafeLoad("n: 123456789012345678901234567890\nm: -0x7fffffffffffffffff\nk: 9223372036854775807")
	if err != nil {
		t.Fatal(err)
	}
	m := v.(*pycompat.Map)
	n, _ := m.GetStr("n")
	if b, ok := n.(*big.Int); !ok || b.String() != "123456789012345678901234567890" {
		t.Errorf("n = %T %v", n, n)
	}
	mm, _ := m.GetStr("m")
	if b, ok := mm.(*big.Int); !ok || b.String() != "-2361183241434822606847" {
		t.Errorf("m = %T %v", mm, mm)
	}
	if k, _ := m.GetStr("k"); k != int64(9223372036854775807) {
		t.Errorf("k = %T %v", k, k)
	}
}

func TestTimestampValues(t *testing.T) {
	v, err := SafeLoad("a: 2001-12-14t21:59:43.10-05:00\nb: 2001-12-14 21:59:43.5 Z\nc: 2001-1-4 1:02:03\nd: 2001-12-14 21:59:43 +5")
	if err != nil {
		t.Fatal(err)
	}
	m := v.(*pycompat.Map)
	a, _ := m.GetStr("a")
	if d, ok := a.(pycompat.DateTime); !ok || d.Micro != 100000 || !d.Aware || d.Offset != -5*3600 || d.H != 21 {
		t.Errorf("a = %#v", a)
	}
	b, _ := m.GetStr("b")
	if d, ok := b.(pycompat.DateTime); !ok || d.Micro != 500000 || !d.Aware || d.Offset != 0 {
		t.Errorf("b = %#v", b)
	}
	c, _ := m.GetStr("c")
	if d, ok := c.(pycompat.DateTime); !ok || d.Aware || d.M != 1 || d.D != 4 {
		t.Errorf("c = %#v", c)
	}
	d, _ := m.GetStr("d")
	if x, ok := d.(pycompat.DateTime); !ok || x.Offset != 5*3600 {
		t.Errorf("d = %#v", d)
	}
	for _, ok := range []string{"2000-02-29", "2400-02-29"} {
		if _, err := SafeLoad(ok); err != nil {
			t.Errorf("%s is a leap day: %v", ok, err)
		}
	}
	for _, bad := range []string{"1900-02-29", "2100-02-29", "2001-04-31"} {
		if kind2(bad) != "ValueError" {
			t.Errorf("%s is not a date", bad)
		}
	}
}

func kind2(doc string) string { _, err := SafeLoad(doc); return kind(err) }

// Bounds: a document that expands or nests past what the engine will diff is refused as a ValueError (R000), never
// loaded and never reported as an unparseable file.
func TestHugeAndDeepInputFailsClosed(t *testing.T) {
	if got := kind2(strings.Repeat("[", 300) + strings.Repeat("]", 300)); got != "ValueError" {
		t.Errorf("300 nested lists: %s", got)
	}
	if got := kind2(strings.Repeat("[", 100) + strings.Repeat("]", 100)); got != "ok" {
		t.Errorf("100 nested lists: %s", got)
	}
	if got := kind2(strings.Repeat("a: {", 300) + "b: 1" + strings.Repeat("}", 300)); got != "ValueError" {
		t.Errorf("300 nested maps: %s", got)
	}
	var b strings.Builder
	for i := 0; i < MaxNodes+10; i++ {
		b.WriteString("- 1\n")
	}
	if got := kind2(b.String()); got != "ValueError" {
		t.Errorf("%d items: %s", MaxNodes+10, got)
	}
	// Merge sources nested past the limit.
	var m strings.Builder
	m.WriteString("a0: &a0 {x: 1}\n")
	for i := 1; i < 300; i++ {
		fmt.Fprintf(&m, "a%d: &a%d {<<: *a%d}\n", i, i, i-1)
	}
	if got := kind2(m.String()); got != "ValueError" {
		t.Errorf("a chain of 300 merges: %s", got)
	}
	// A short chain is fine and carries the key through.
	var s strings.Builder
	s.WriteString("a0: &a0 {x: 1}\n")
	for i := 1; i < 20; i++ {
		fmt.Fprintf(&s, "a%d: &a%d {<<: *a%d}\n", i, i, i-1)
	}
	v, err := SafeLoad(s.String())
	if err != nil {
		t.Fatal(err)
	}
	last, _ := v.(*pycompat.Map).GetStr("a19")
	if x, _ := last.(*pycompat.Map).GetStr("x"); x != int64(1) {
		t.Errorf("a19 = %v", pycompat.Repr(last))
	}
}

func TestSafeLoadAll(t *testing.T) {
	docs, err := SafeLoadAll("a: 1\n---\n- x\n---\n---\n~\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	var reprs []string
	for _, d := range docs {
		reprs = append(reprs, pycompat.Repr(d))
	}
	if got := strings.Join(reprs, " | "); got != "{'a': 1} | ['x'] | None | None" {
		t.Errorf("documents: %s", got)
	}
	if docs, err := SafeLoadAll("", 0); err != nil || len(docs) != 0 {
		t.Errorf("an empty stream: %v %v", docs, err)
	}
	// The bound is per document: three documents of five nodes each pass a limit of five.
	if docs, err := SafeLoadAll("[1,2,3]\n---\n[4,5,6]\n---\n[7,8,9]", 5); err != nil || len(docs) != 3 {
		t.Errorf("per-document bound: %v %v", docs, err)
	}
	if _, err := SafeLoadAll("[1,2,3]", 4); kind(err) != "ValueError" {
		t.Errorf("past the bound: %v", err)
	}
	// An alias bomb in a later document does not hide behind a good first one.
	bomb := "a: &a [x, x, x, x, x, x, x, x, x, x]\n"
	prev := "a"
	for i := range 6 {
		n := string(rune('b' + i))
		bomb += n + ": &" + n + " [" + strings.Repeat("*"+prev+", ", 9) + "*" + prev + "]\n"
		prev = n
	}
	if _, err := SafeLoadAll("ok: 1\n---\n"+bomb, 1000); kind(err) != "ValueError" {
		t.Errorf("a bomb in the second document: %v", err)
	}
	for _, bad := range []string{"a: 1\n---\na: [", "a: 1\n---\n!!set {x}", "a: *nope"} {
		if _, err := SafeLoadAll(bad, 0); kind(err) != "YAMLError" {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := SafeLoadAll("0b_\n", 0); kind(err) != "ValueError" {
		t.Errorf("a ValueError in a stream: %v", err)
	}
}

// SafeLoadStream has one bound for all documents of a text, where SafeLoadAll has one for each.
func TestSafeLoadStreamBoundsTheWholeText(t *testing.T) {
	doc := "[" + strings.Repeat("1,", MaxNodes/2) + "1]\n"
	if docs, err := SafeLoadStream(doc); err != nil || len(docs) != 1 {
		t.Errorf("one document under the bound: %d documents, %v", len(docs), err)
	}
	two := doc + "---\n" + doc
	if _, err := SafeLoadStream(two); kind(err) != "ValueError" {
		t.Errorf("two documents, together past the bound: %v", err)
	}
	if docs, err := SafeLoadAll(two, 0); err != nil || len(docs) != 2 {
		t.Errorf("the bound for each document: %d documents, %v", len(docs), err)
	}
	if docs, err := SafeLoadStream("a: 1\n---\n- x\n---\n---\n~\n"); err != nil || len(docs) != 4 {
		t.Errorf("an ordinary stream: %v %v", docs, err)
	}
	if _, err := SafeLoadStream("a: 1\n---\na: ["); kind(err) != "YAMLError" {
		t.Errorf("a later document that does not parse: %v", err)
	}
}

// Merge keys can repeat a mapping many times without building it. That counts too, also when the mapping is empty.
func TestMergeKeysAreBounded(t *testing.T) {
	nest := func(inner string, levels int) string {
		for i := range levels {
			a := "l" + strconv.Itoa(i)
			inner = "{<<: [&" + a + " " + inner + strings.Repeat(", *"+a, 9) + "]}"
		}
		return inner
	}
	for _, inner := range []string{"{}", "{k: 1}"} {
		if v, err := SafeLoad(nest(inner, 3)); err != nil {
			t.Errorf("%s merged a thousand times: %v %v", inner, v, err)
		}
		if _, err := SafeLoad(nest(inner, 40)); kind(err) != "ValueError" {
			t.Errorf("%s in forty levels: %v", inner, err)
		}
	}
}

// The length of an integer counts: aliases build it again each time.
func TestLongIntegersAreBounded(t *testing.T) {
	long := "a: &a 0x1" + strings.Repeat("7", 3200) + "\nb: ["
	if _, err := SafeLoad(long + strings.Repeat("*a,", 1000) + "*a]"); err != nil {
		t.Errorf("a thousand times: %v", err)
	}
	if _, err := SafeLoad(long + strings.Repeat("*a,", 4100) + "*a]"); kind(err) != "ValueError" {
		t.Errorf("four thousand times: %v", err)
	}
	for name, s := range map[string]string{"decimal": strings.Repeat("9", 4301), "hexadecimal": "0x" + strings.Repeat("f", 4299), "base 60": "1" + strings.Repeat(":10", 1434)} {
		if _, err := SafeLoad("a: " + s); kind(err) != "ValueError" {
			t.Errorf("%s, too many digits: %v", name, err)
		}
		if _, err := SafeLoad("a: " + s[:4000]); err != nil {
			t.Errorf("%s, 4000 characters: %v", name, err)
		}
	}
}

// So does the length of any other value, as a value and as a key: aliases and merge keys repeat it.
func TestLongValuesAreBounded(t *testing.T) {
	long := strings.Repeat("k", 64000)
	for name, s := range map[string]string{
		"alias": "a: &a " + long + "\nb: [" + strings.Repeat("*a,", 250) + "*a]\n",
		"merge": "a: &a\n  ? " + long + "\n  : 1\nb: [" + strings.Repeat("{<<: *a},", 250) + "1]\n",
	} {
		if _, err := SafeLoad(s); kind(err) != "ValueError" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := SafeLoad("a: |\n " + strings.Repeat("x", 7<<20)); err != nil {
		t.Errorf("one long text: %v", err)
	}
}

// Several texts share a budget, which ends with the caller too.
func TestBudget(t *testing.T) {
	b := NewBudget(10)
	for i := range 2 {
		if _, err := b.SafeLoad(t.Context(), "[1, 2]"); err != nil {
			t.Fatalf("text %d: %v", i, err)
		}
	}
	if _, err := b.SafeLoadStream(t.Context(), "[1, 2]"); kind(err) != "ValueError" {
		t.Errorf("past the budget: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := NewBudget(10).SafeLoad(ctx, "1"); !errors.Is(err, context.Canceled) {
		t.Errorf("SafeLoad, the caller has gone: %v", err)
	}
	if _, err := NewBudget(10).SafeLoadStream(ctx, "1"); !errors.Is(err, context.Canceled) {
		t.Errorf("SafeLoadStream, the caller has gone: %v", err)
	}
}

// A text of very many short values is refused before it is parsed; one that is only long is not.
func TestDenseTextIsRefusedFirst(t *testing.T) {
	line := strings.Repeat("- ", 100) + "a\n"
	key := strings.Repeat("? ", 100) + "a\n"
	for _, s := range []string{"[" + strings.Repeat("1,", maxMarks) + "1]", strings.Repeat("-\n", maxMarks+1), strings.Repeat("{", maxMarks+1),
		strings.Repeat(line, maxMarks/100), strings.Repeat(key, maxMarks/100), strings.Repeat("-\t", maxMarks+1), strings.Repeat("?\t", maxMarks+1),
		strings.Repeat("-\r", maxMarks+1), strings.Repeat("-\u0085", maxMarks+1), strings.Repeat("-\u2028", maxMarks+1)} {
		if err := dense(s); kind(err) != "ValueError" {
			t.Errorf("%.6q...: %v", s, err)
		}
		if _, err := SafeLoad(s); kind(err) != "ValueError" {
			t.Errorf("SafeLoad %.6q...: %v", s, err)
		}
		if _, err := SafeLoadStream(s); kind(err) != "ValueError" {
			t.Errorf("SafeLoadStream %.6q...: %v", s, err)
		}
	}
	if err := dense(strings.Repeat("a\r\n", maxMarks)); err != nil {
		t.Errorf("a line that ends with two characters counts twice: %v", err)
	}
	if _, err := SafeLoad("a: |\n" + strings.Repeat(" one line, of a long text: with marks\n", 100000)); err != nil {
		t.Errorf("a long text: %v", err)
	}
}

func TestErrorMessages(t *testing.T) {
	if got := (&Error{Msg: "x"}).Error(); got != "yaml: x" {
		t.Error(got)
	}
	if got := (&ValueError{Msg: "x"}).Error(); got != "ValueError: x" {
		t.Error(got)
	}
	_, err := SafeLoad("!!python/object:os.system x")
	if err == nil || !strings.Contains(err.Error(), "could not determine a constructor") {
		t.Errorf("a refused tag names the tag: %v", err)
	}
}

// The documented difference from PyYAML: the non-specific tag `!` is not reported by the parser.
func TestNonSpecificTagKnownDifference(t *testing.T) {
	for doc, want := range map[string]string{"! 123": "123", "! [1]": "[1]"} {
		v, err := SafeLoad(doc)
		if err != nil || pycompat.Repr(v) != want {
			t.Errorf("%q: %v %v", doc, pycompat.Repr(v), err)
		}
	}
	if v, err := SafeLoad("! '123'"); err != nil || pycompat.Repr(v) != "'123'" {
		t.Errorf("the documented difference changed: %v %v", pycompat.Repr(v), err)
	}
}
