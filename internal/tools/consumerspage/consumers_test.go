// Package consumerspage keeps docs/consumers.md true: the page's tables are checked against the release workflow, the
// script it calls to copy release assets, the GitHub App's constants and each action's action.yml.
package consumerspage

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/jfillman/clearance/internal/githubapp"
)

const (
	page     = "docs/consumers.md"
	workflow = ".github/workflows/release.yaml"
)

func read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// rows returns the cells of each table row between <!-- consumers:name --> and its closing marker.
func rows(t *testing.T, name string) [][]string {
	t.Helper()
	doc := read(t, page)
	open, end := "<!-- consumers:"+name+" -->", "<!-- /consumers:"+name+" -->"
	i, j := strings.Index(doc, open), strings.Index(doc, end)
	if i < 0 || j < i {
		t.Fatalf("%s: the markers %s ... %s are missing", page, open, end)
	}
	var out [][]string
	for _, l := range strings.Split(doc[i+len(open):j], "\n") {
		if !strings.HasPrefix(l, "|") || strings.HasPrefix(l, "|---") {
			continue
		}
		cells := strings.Split(strings.Trim(l, "|"), "|")
		for k := range cells {
			cells[k] = strings.Trim(cells[k], " ") // a backticked value keeps its own inner spaces
		}
		out = append(out, cells)
	}
	if len(out) < 2 {
		t.Fatalf("%s: no table between %s and %s", page, open, end)
	}
	return out[1:] // drop the header
}

func ticks(s string) []string {
	var out []string
	for _, m := range regexp.MustCompile("`([^`]*)`").FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}

// diff reports names in have but not in want, each naming the item and the file to change.
func diff(t *testing.T, kind string, have, want map[string]bool, haveIn, fix string) {
	t.Helper()
	for _, n := range keys(have) {
		if !want[n] {
			t.Errorf("%s %q is in %s but not %s", kind, n, haveIn, fix)
		}
	}
}

func keys(m map[string]bool) []string {
	var k []string
	for n := range m {
		k = append(k, n)
	}
	sort.Strings(k)
	return k
}

func TestChartsMatchTheWorkflow(t *testing.T) {
	onPage := map[string]bool{}
	for _, r := range rows(t, "artifacts") {
		if strings.HasPrefix(r[0], "Chart `") {
			onPage[ticks(r[0])[0]] = true
		}
	}
	pushed := map[string]bool{}
	for _, m := range regexp.MustCompile(`helm push "dist/([\w-]+)-\$\{VERSION\}\.tgz"`).FindAllStringSubmatch(read(t, workflow), -1) {
		pushed[m[1]] = true
	}
	if len(pushed) == 0 || len(onPage) == 0 {
		t.Fatalf("found %d charts pushed by %s and %d on %s: the parser is out of date", len(pushed), workflow, len(onPage), page)
	}
	diff(t, "chart", pushed, onPage, workflow, "listed in "+page+" (add a Chart row)")
	diff(t, "chart", onPage, pushed, page, "pushed by "+workflow+" (remove the row or add the push)")
}

// copiedAssets returns the file names the release workflow puts in dist/ by `cp` or `--out`, plus what the scripts it
// calls with dist copy (the array `files=( ... )` and the `"$root"/<dir>/<glob>` loops) and SHA256SUMS.
func copiedAssets(t *testing.T) map[string]bool {
	t.Helper()
	wf := read(t, workflow)
	got := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)(?:\bcp [^\n]*? |--out )dist/([\w.-]+)`).FindAllStringSubmatch(wf, -1) {
		got[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`(?m)^\s*(tools/[\w-]+\.sh) dist\b`).FindAllStringSubmatch(wf, -1) {
		sc := read(t, m[1])
		if a := regexp.MustCompile(`(?s)files=\((.*?)\n\)`).FindStringSubmatch(sc); a != nil {
			for _, l := range strings.Split(a[1], "\n") {
				if f := strings.Fields(l); len(f) > 0 && !strings.HasPrefix(f[0], "#") {
					got[filepath.Base(f[0])] = true
				}
			}
		}
		for _, g := range regexp.MustCompile(`"\$root"/([\w./*-]+)`).FindAllStringSubmatch(sc, -1) {
			matches, _ := filepath.Glob(filepath.Join("..", "..", "..", g[1]))
			for _, f := range matches {
				got[filepath.Base(f)] = true
			}
		}
		for _, c := range regexp.MustCompile(`(?m)^cp [^\n]* "\$dist/([\w.-]+)"`).FindAllStringSubmatch(sc, -1) {
			got[c[1]] = true // a file copied under a new name
		}
		if strings.Contains(sc, "SHA256SUMS") {
			got["SHA256SUMS"] = true
		}
	}
	return got
}

func TestReleaseAssetsMatchTheWorkflow(t *testing.T) {
	onPage := map[string]bool{}
	for _, r := range rows(t, "artifacts") {
		if !strings.Contains(r[1], "Release asset") {
			continue
		}
		for _, f := range ticks(r[1]) {
			// versioned or per-image names (X.Y.Z, <image>) are made by the workflow, not copied from the tree
			if strings.ContainsAny(f, "<") || strings.Contains(f, "X.Y.Z") || strings.HasPrefix(f, ".") || !strings.ContainsAny(f, ".") && f != "SHA256SUMS" {
				continue
			}
			if strings.Contains(f, "*") { // "every *.schema.json under schemas/"
				matches, _ := filepath.Glob(filepath.Join("..", "..", "..", "schemas", f))
				for _, m := range matches {
					onPage[filepath.Base(m)] = true
				}
				continue
			}
			onPage[f] = true
		}
	}
	copied := copiedAssets(t)
	if len(copied) == 0 || len(onPage) == 0 {
		t.Fatalf("found %d assets copied by %s and %d on %s: the parser is out of date", len(copied), workflow, len(onPage), page)
	}
	diff(t, "release asset", copied, onPage, workflow+" (or the script it calls)", "listed in "+page+" (add it to a Release asset row)")
	diff(t, "release asset", onPage, copied, page, "copied into dist/ by "+workflow+" (or the script it calls)")
}

func TestCheckRunsMatchTheApp(t *testing.T) {
	want := map[string]string{
		"Check-run name": githubapp.IdentityCheck + "\n" + githubapp.ScopeCheck,
		"Title prefix":   githubapp.NeedsPersonTitle,
		"Comment marker": githubapp.CommentMarker,
	}
	have := map[string][]string{}
	for _, r := range rows(t, "check-runs") {
		v := r[1]
		if len(v) < 2 || v[0] != '`' || v[len(v)-1] != '`' {
			t.Errorf("%s: the value %q of %q is not in backticks", page, v, r[0])
			continue
		}
		have[r[0]] = append(have[r[0]], v[1:len(v)-1])
	}
	for item, w := range want {
		got := have[item]
		sort.Strings(got)
		if g := strings.Join(got, "\n"); g != w {
			t.Errorf("%s: %q lists %q but internal/githubapp/githubapp.go has %q: change %s or the constant", page, item, strings.ReplaceAll(g, "\n", " and "), strings.ReplaceAll(w, "\n", " and "), page)
		}
	}
	for item := range have {
		if _, ok := want[item]; !ok {
			t.Errorf("%s: %q has no constant in internal/githubapp/githubapp.go: remove the row or add the constant here", page, item)
		}
	}
}

// requiredWord maps the page's Required column to action.yml's flag. The page may name the steps that need an input
// (the terraform action's "release, report"): "all steps" is required in action.yml, a list of steps is optional there
// and enforced by the command. Outputs have an empty cell.
func requiredWord(cell string) string {
	switch cell {
	case "", "yes", "no":
		return cell
	case "all steps":
		return "yes"
	default:
		return "no"
	}
}

func TestActionsMatchTheirActionYml(t *testing.T) {
	have := map[string]map[string]bool{} // action -> "kind name required default"
	for _, r := range rows(t, "actions") {
		a := strings.Trim(r[0], "`")
		if have[a] == nil {
			have[a] = map[string]bool{}
		}
		// A blank cell means no default; `""` means an explicit empty default. They are kept apart.
		d := "absent"
		if r[4] != "" {
			d = fmt.Sprintf("%q", strings.Trim(r[4], "`"))
			if r[4] == "`\"\"`" {
				d = `""`
			}
		}
		have[a][fmt.Sprintf("%s %s required=%s default=%s", r[1], strings.Trim(r[2], "`"), requiredWord(r[3]), d)] = true
	}
	dirs, _ := filepath.Glob("../../../*/action.yml")
	for _, d := range dirs {
		if a := filepath.Base(filepath.Dir(d)); have[a] == nil {
			t.Errorf("action %q has %s/action.yml but no rows in %s: add them", a, a, page)
		}
	}
	for a, rowsOf := range have {
		file := a + "/action.yml"
		var y struct {
			Inputs map[string]struct {
				Required bool    `yaml:"required"`
				Default  *string `yaml:"default"`
			} `yaml:"inputs"`
			Outputs map[string]any `yaml:"outputs"`
		}
		if err := yaml.Unmarshal([]byte(read(t, file)), &y); err != nil {
			t.Errorf("%s: %v", file, err)
			continue
		}
		want := map[string]bool{}
		for n, in := range y.Inputs {
			req, def := "no", "absent"
			if in.Required {
				req = "yes"
			}
			if in.Default != nil {
				def = fmt.Sprintf("%q", *in.Default)
			}
			want[fmt.Sprintf("input %s required=%s default=%s", n, req, def)] = true
		}
		for n := range y.Outputs {
			want[fmt.Sprintf("output %s required= default=absent", n)] = true
		}
		diff(t, "action "+a+": row", rowsOf, want, page, file+" (fix the row)")
		diff(t, "action "+a+": entry", want, rowsOf, file, page+" (add or fix the row)")
	}
}
