// Package errorcodes keeps docs/errors.yaml, the page of every error and refusal code (DOC-8), in step with the source:
// every code the Go source under internal/ raises has an entry, and every entry has a code.
package errorcodes

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// codeRx is a whole string literal that is a code: DG- (the deployment gate), DF- (agent definition review) or PK-
// (packets, receipts, revocations and sampling), then capitals, digits and dashes. Only literals in non-test Go files
// under internal/ count, read from the syntax tree, so a code named in a comment or a test does not. A new prefix is
// added here and in the entries' component.
var codeRx = regexp.MustCompile(`^(?:DG|DF|PK)-[A-Z0-9]+(?:-[A-Z0-9]+)*$`)

const root = "../../.."

// found returns every code in the source with the files that spell it.
func found(t *testing.T) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err == nil && codeRx.MatchString(s) {
				rel, _ := filepath.Rel(root, path)
				out[s] = append(out[s], filepath.ToSlash(rel))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type entry struct {
	Code      string `yaml:"code"`
	Component string `yaml:"component"`
	Where     string `yaml:"where"`
	Meaning   string `yaml:"meaning"`
	Cause     string `yaml:"cause"`
	Fix       string `yaml:"fix"`
	Source    string `yaml:"source"`
}

func entries(t *testing.T, path string) []entry {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Codes []entry `yaml:"codes"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return doc.Codes
}

// check returns what is wrong between the codes found and the entries.
func check(codes map[string][]string, es []entry) []string {
	var bad []string
	have := map[string]bool{}
	for _, e := range es {
		if have[e.Code] {
			bad = append(bad, "docs/errors.yaml: "+e.Code+" has two entries")
		}
		have[e.Code] = true
		if !codeRx.MatchString(e.Code) {
			bad = append(bad, "docs/errors.yaml: "+strconv.Quote(e.Code)+" is not a code (DG-, DF- or PK- and capitals)")
		} else if _, ok := codes[e.Code]; !ok {
			bad = append(bad, "docs/errors.yaml: "+e.Code+" has no code in internal/ (a stale entry: remove it)")
		}
		for name, v := range map[string]string{"component": e.Component, "where": e.Where, "meaning": e.Meaning, "cause": e.Cause, "fix": e.Fix, "source": e.Source} {
			if strings.TrimSpace(v) == "" {
				bad = append(bad, "docs/errors.yaml: "+e.Code+" has no "+name)
			}
		}
	}
	for c, files := range codes {
		if !have[c] {
			bad = append(bad, c+" is raised in "+files[0]+" and has no entry in docs/errors.yaml")
		}
	}
	sort.Strings(bad)
	return bad
}

func TestEveryCodeHasAPageAndEveryPageACode(t *testing.T) {
	codes := found(t)
	names := make([]string, 0, len(codes))
	for c := range codes {
		names = append(names, c)
	}
	sort.Strings(names)
	t.Logf("%d codes found in internal/: %s", len(names), strings.Join(names, " "))
	if len(names) < 50 {
		t.Fatalf("only %d codes found: the extraction is broken", len(names))
	}
	for _, p := range check(codes, entries(t, filepath.Join(root, "docs", "errors.yaml"))) {
		t.Error(p)
	}
}

// A code without an entry, an entry without a code, and an entry with a blank field are each reported.
func TestTheCheckSeesWhatIsMissing(t *testing.T) {
	codes := map[string][]string{"DG-A": {"internal/gate/a.go"}, "PK-B": {"internal/server/b.go"}}
	full := func(c string) entry {
		return entry{Code: c, Component: "gate", Where: "w", Meaning: "m", Cause: "c", Fix: "f", Source: "s"}
	}
	if bad := check(codes, []entry{full("DG-A"), full("PK-B")}); len(bad) != 0 {
		t.Fatalf("a complete set is clean, got %v", bad)
	}
	if bad := check(codes, []entry{full("DG-A")}); len(bad) != 1 || !strings.Contains(bad[0], "PK-B is raised in internal/server/b.go") {
		t.Errorf("a code with no entry: %v", bad)
	}
	if bad := check(codes, []entry{full("DG-A"), full("PK-B"), full("DG-GONE")}); len(bad) != 1 || !strings.Contains(bad[0], "DG-GONE has no code") {
		t.Errorf("an entry with no code: %v", bad)
	}
	blank := full("DG-A")
	blank.Fix = " "
	if bad := check(codes, []entry{blank, full("PK-B")}); len(bad) != 1 || !strings.Contains(bad[0], "has no fix") {
		t.Errorf("a blank field: %v", bad)
	}
}
