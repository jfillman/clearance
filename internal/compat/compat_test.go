package compat

import (
	"reflect"
	"strings"
	"testing"
)

func TestEmbeddedTableParses(t *testing.T) {
	tab := Embedded()
	if _, ok := tab.Exact("0.57.3"); !ok {
		t.Fatal("0.57.3, the last release before N-6, is not in the table")
	}
}

func TestAcceptsAndRefuses(t *testing.T) {
	tab := Table{Format: 1, Releases: []Release{
		{Core: "0.58.0", MinCore: "0.0.0", Providers: map[string]Range{"a": {Min: "0.57.0"}, "b": {Min: "0.50.0", Max: "0.60.0"}}},
	}}
	for _, c := range []struct {
		core, prog, ver string
		ok              bool
	}{
		{"0.58.0", "a", "0.57.0", true},
		{"0.58.0", "a", "v0.58.3", true},
		{"0.58.0", "a", "0.56.9", false}, // older than min
		{"0.58.4", "a", "0.56.9", false}, // a patch follows the 0.58.0 row
		{"0.58.0", "b", "0.60.0", false}, // max is exclusive
		{"0.58.0", "b", "0.59.9", true},
		{"0.58.0", "zzz", "0.0.1", true},   // no range for the program
		{"0.58.0", "a", "dev", true},       // a version that is not X.Y.Z is not checked
		{"0.58.0", "a", "0.1.0-dev", true}, // a suffixed version is not X.Y.Z: not checked
		{"dev", "a", "0.0.1", true},        // a core without a version checks nothing
		{"0.57.0", "a", "0.0.1", true},     // older than every row
	} {
		if ok, why := tab.Accepts(c.core, c.prog, c.ver); ok != c.ok || (!ok && why == "") {
			t.Errorf("%+v: ok=%v why=%q", c, ok, why)
		}
	}
}

func TestParseRejectsABadTable(t *testing.T) {
	for _, in := range []string{
		`{"format":2,"releases":[]}`,
		`{"format":1,"releases":[{"core":"1.0","min_core":"0.0.0"}]}`,
		`{"format":1,"releases":[{"core":"0.2.0","min_core":"0.0.0"},{"core":"0.1.0","min_core":"0.0.0"}]}`,
		`{"format":1,"releases":[{"core":"0.1.0","min_core":"0.0.0","extra":1}]}`,
		`{"format":1,"releases":[{"core":"0.1.0","min_core":"0.0.0","providers":{"a":{"min":"x"}}}]}`,
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("accepted %s", in)
		}
	}
}

func TestParseHeader(t *testing.T) {
	if p, v, ok := ParseHeader("argocd-agent/0.58.0"); !ok || p != "argocd-agent" || v != "0.58.0" {
		t.Fatal(p, v, ok)
	}
	for _, bad := range []string{"", "x", "/1.0.0", "a/", "a b/1.0.0"} {
		if _, _, ok := ParseHeader(bad); ok {
			t.Errorf("parsed %q", bad)
		}
	}
}

// The release row 0.60.0 keeps the provider bounds of 0.58.0: a row does not inherit them.
func TestTheEmbeddedTableKeepsProviderBoundsAcrossRows(t *testing.T) {
	tab := Embedded()
	for _, core := range []string{"0.58.0", "0.60.0"} {
		for _, p := range []string{"argocd-agent", "observe-k8s", "observe-aws"} {
			if ok, _ := tab.Accepts(core, p, "0.56.0"); ok {
				t.Errorf("core %s accepts %s 0.56.0", core, p)
			}
			if ok, why := tab.Accepts(core, p, "0.57.0"); !ok {
				t.Errorf("core %s refuses %s 0.57.0: %s", core, p, why)
			}
		}
	}
}

func TestParse3Boundaries(t *testing.T) {
	for in, want := range map[string]struct {
		v  [3]int
		ok bool
	}{
		"1.2.3":                    {[3]int{1, 2, 3}, true},
		"v1.2.3":                   {[3]int{1, 2, 3}, true},
		" 1.2.3 ":                  {[3]int{1, 2, 3}, true},
		"1.2.3-rc1":                {[3]int{1, 2, 3}, true},
		"1.2.3+build":              {[3]int{1, 2, 3}, true},
		"0.0.0":                    {[3]int{}, true},
		"1.2":                      {[3]int{}, false},
		"1.2.3.4":                  {[3]int{}, false},
		"1.2.":                     {[3]int{}, false},
		"1..3":                     {[3]int{}, false},
		"01.2.3":                   {[3]int{}, false}, // a leading zero is not a version
		"1.2.-3":                   {[3]int{}, false},
		"1.2.x":                    {[3]int{}, false},
		"":                         {[3]int{}, false},
		"vv1.2.3":                  {[3]int{}, false},
		"99999999999999999999.0.0": {[3]int{}, false}, // overflows int
	} {
		v, ok := Parse3(in)
		if ok != want.ok || (ok && v != want.v) {
			t.Errorf("%q: %v %v, want %v %v", in, v, ok, want.v, want.ok)
		}
	}
}

func TestParseStrictRefusesSuffixes(t *testing.T) {
	for in, ok := range map[string]bool{"1.2.3": true, "v1.2.3": true, "1.2.3-rc1": false, "1.2.3+b": false, "1.2": false, "dev": false} {
		if _, got := ParseStrict(in); got != ok {
			t.Errorf("%q: %v", in, got)
		}
	}
}

func TestLessIsNumericNotLexical(t *testing.T) {
	for _, c := range []struct {
		a, b     string
		less, ok bool
	}{
		{"0.9.0", "0.10.0", true, true}, // 9 < 10 numerically
		{"0.10.0", "0.9.0", false, true},
		{"1.0.0", "0.99.99", false, true},
		{"1.2.3", "1.2.3", false, true}, // equal is not less
		{"1.2.3-rc1", "1.2.3", false, true},
		{"1.2.2", "1.2.3", true, true},
		{"x", "1.0.0", false, false},
		{"1.0.0", "x", false, false},
	} {
		l, ok := Less(c.a, c.b)
		if l != c.less || ok != c.ok {
			t.Errorf("Less(%q,%q) = %v,%v", c.a, c.b, l, ok)
		}
	}
}

func rows(cores ...string) Table {
	t := Table{Format: 1}
	for _, c := range cores {
		t.Releases = append(t.Releases, Release{Core: c, MinCore: "0.0.0"})
	}
	return t
}

func TestRowFollowsTheNewestAtOrBelow(t *testing.T) {
	tab := rows("0.58.0", "0.60.0", "0.62.0")
	for _, c := range []struct {
		core, want string
		ok         bool
	}{
		{"0.58.0", "0.58.0", true},
		{"0.59.9", "0.58.0", true},
		{"0.60.0", "0.60.0", true},
		{"0.61.5", "0.60.0", true},
		{"v0.62.0", "0.62.0", true},
		{"0.100.0", "0.62.0", true},
		{"1.0.0", "0.62.0", true},
		{"0.57.99", "", false},
		{"bogus", "", false},
		{"", "", false},
	} {
		r, ok := tab.Row(c.core)
		if ok != c.ok || r.Core != c.want {
			t.Errorf("%q: %q %v", c.core, r.Core, ok)
		}
	}
	if _, ok := (Table{}).Row("1.0.0"); ok {
		t.Error("an empty table has a row")
	}
}

func TestExactAndPrevious(t *testing.T) {
	tab := rows("0.58.0", "0.60.0", "0.62.0")
	if r, ok := tab.Exact("v0.60.0"); !ok || r.Core != "0.60.0" {
		t.Fatal(r, ok)
	}
	for _, c := range []string{"0.60.1", "0.59.0", "bogus", ""} {
		if _, ok := tab.Exact(c); ok {
			t.Errorf("Exact(%q) found a row", c)
		}
	}
	for _, c := range []struct {
		core, want string
		ok         bool
	}{
		{"0.62.0", "0.60.0", true},
		{"0.61.0", "0.60.0", true}, // strictly below, not necessarily a row
		{"0.60.0", "0.58.0", true}, // the release itself is not its own previous
		{"0.60.1", "0.60.0", true},
		{"0.58.0", "", false}, // nothing below the oldest row
		{"0.1.0", "", false},
		{"bogus", "", false},
	} {
		r, ok := tab.Previous(c.core)
		if ok != c.ok || r.Core != c.want {
			t.Errorf("Previous(%q) = %q %v", c.core, r.Core, ok)
		}
	}
}

func TestPrograms(t *testing.T) {
	tab := Table{Format: 1, Releases: []Release{
		{Core: "0.1.0", MinCore: "0.0.0", Providers: map[string]Range{"b": {}, "a": {}}},
		{Core: "0.2.0", MinCore: "0.0.0", Providers: map[string]Range{"c": {}, "a": {}}},
		{Core: "0.3.0", MinCore: "0.0.0"},
	}}
	if got := tab.Programs(); !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Fatal(got)
	}
	if got := (Table{}).Programs(); len(got) != 0 {
		t.Fatal(got)
	}
}

// The bounds: Min is inclusive, Max exclusive, both together form a half-open window, and each refusal names the
// program, the version and the bound.
func TestAcceptsWindowEdgesAndReasons(t *testing.T) {
	tab := Table{Format: 1, Releases: []Release{
		{Core: "1.0.0", MinCore: "0.0.0", Providers: map[string]Range{"w": {Min: "1.2.0", Max: "2.0.0"}, "open": {}, "maxonly": {Max: "1.0.0"}}},
	}}
	for _, c := range []struct {
		prog, ver string
		ok        bool
	}{
		{"w", "1.1.99", false},
		{"w", "1.2.0", true},
		{"w", "1.9.99", true},
		{"w", "2.0.0", false},
		{"w", "v2.0.1", false},
		{"w", "10.0.0", false}, // numeric, not lexical
		{"w", "1.10.0", true},
		{"open", "0.0.0", true},
		{"maxonly", "0.99.99", true},
		{"maxonly", "1.0.0", false},
	} {
		ok, why := tab.Accepts("1.0.0", c.prog, c.ver)
		if ok != c.ok || ok != (why == "") {
			t.Errorf("%s %s: ok=%v why=%q", c.prog, c.ver, ok, why)
		}
	}
	_, why := tab.Accepts("1.0.3", "w", "1.1.0")
	for _, s := range []string{"w", "1.1.0", "1.2.0", "1.0.3"} {
		if !strings.Contains(why, s) {
			t.Errorf("reason %q lacks %q", why, s)
		}
	}
	_, why = tab.Accepts("1.0.0", "w", "2.0.0")
	if !strings.Contains(why, "2.0.0") || !strings.Contains(why, "not older") {
		t.Errorf("reason %q", why)
	}
}

// The value is trimmed once and every check runs on the trimmed value: a padded header parses, whitespace inside it,
// an over-long value and an empty program or version do not.
func TestParseHeaderEdges(t *testing.T) {
	long := "a/" + strings.Repeat("1", 199) // 201 bytes
	for _, tc := range []struct {
		name, in, program, version string
		ok                         bool
	}{
		{"plain", "argocd-agent/0.58.0", "argocd-agent", "0.58.0", true},
		{"padded spaces and newline", "  a/1.0.0\n", "a", "1.0.0", true},
		{"padded tabs and CRLF", "\ta/1.0.0\r\n", "a", "1.0.0", true},
		{"only the first slash splits", "a/b/c", "a", "b/c", true},
		{"200 bytes after trim", "  a/" + strings.Repeat("1", 198) + "  ", "a", strings.Repeat("1", 198), true},
		{"inner space in version", "a/1.0 .0", "", "", false},
		{"inner space in program", "a b/1.0.0", "", "", false},
		{"inner tab", "a/1.0\t.0", "", "", false},
		{"inner newline", "a/1.0\n.0", "", "", false},
		{"over-long", long, "", "", false},
		{"over-long after trim", " " + long + " ", "", "", false},
		{"empty", "", "", "", false},
		{"whitespace only", " \t ", "", "", false},
		{"no slash", "a", "", "", false},
		{"empty program", "/1.0.0", "", "", false},
		{"empty program padded", "  /1.0.0", "", "", false},
		{"empty version", "a/", "", "", false},
		{"empty version padded", "a/  ", "", "", false},
		{"space after slash", "a/ 1.0.0", "", "", false},
		{"space before slash", "a /1.0.0", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, v, ok := ParseHeader(tc.in)
			if ok != tc.ok || p != tc.program || v != tc.version {
				t.Errorf("ParseHeader(%q) = %q, %q, %v; want %q, %q, %v", tc.in, p, v, ok, tc.program, tc.version, tc.ok)
			}
		})
	}
}

func TestParseRejectsMoreBadTables(t *testing.T) {
	for _, in := range []string{
		``, `[]`, `{"format":1,"releases":[{"core":"0.1.0","min_core":"0.0.0"},{"core":"0.1.0","min_core":"0.0.0"}]}`, // equal rows
		`{"format":1,"releases":[{"core":"0.1.0","min_core":"bad"}]}`,
		`{"format":1,"releases":[{"core":"0.1.0","min_core":"0.0.0","providers":{"a":{"max":"1"}}}]}`,
		`{"format":0,"releases":[]}`,
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("accepted %s", in)
		}
	}
	if tab, err := Parse([]byte(`{"format":1,"releases":[]}`)); err != nil || len(tab.Releases) != 0 {
		t.Fatal(tab, err)
	}
}

func TestEmbeddedProgramsAndOrdering(t *testing.T) {
	tab := Embedded()
	if got := tab.Programs(); len(got) == 0 {
		t.Fatal("the embedded table names no provider program")
	}
	for i := 1; i < len(tab.Releases); i++ {
		if l, ok := Less(tab.Releases[i-1].Core, tab.Releases[i].Core); !ok || !l {
			t.Fatalf("rows %d/%d out of order", i-1, i)
		}
	}
	last := tab.Releases[len(tab.Releases)-1]
	if p, ok := tab.Previous(last.Core); !ok || p.Core != tab.Releases[len(tab.Releases)-2].Core {
		t.Fatal(p, ok)
	}
}
