package gate

import (
	"bytes"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var updateAPI = flag.Bool("update", false, "rewrite testdata/api.golden from go doc")

// TestAPIGolden guards sdk/gate's exported surface, including what it re-exports. Many of its types are aliases of
// internal/describe, internal/token and client types, so an edit to one of those structs changes this Beta API without
// touching this package; the publicapi test checks only the package list. The golden is `go doc -all` of this package,
// then of every aliased type and, for an internal package, every type of that package its fields and methods reach. go doc
// also lists the functions that return a type; those of an internal package are not this one's exports and are left out. A
// change here is a change to a Beta API: say so in the changelog, then run go test ./sdk/gate -run TestAPIGolden -update.
func TestAPIGolden(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go doc")
	}
	got := apiSurface(t)
	golden := filepath.Join("testdata", "api.golden")
	if *updateAPI {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("sdk/gate's exported surface changed (a Beta API, docs/consumers.md). If that is intended, note it in "+
			"the changelog and run: go test ./sdk/gate -run TestAPIGolden -update\n%s", firstDiff(want, got))
	}
}

const modulePath = "github.com/jfillman/clearance"

func apiSurface(t *testing.T) []byte {
	t.Helper()
	var out bytes.Buffer
	out.WriteString(goDoc(t, modulePath+"/sdk/gate"))

	// The aliases: type X = pkg.Y in this package's non-test files.
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	reached := map[string]map[string]bool{} // import path -> type names
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		imports := map[string]string{}
		for _, im := range af.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			name := p[strings.LastIndex(p, "/")+1:]
			if im.Name != nil {
				name = im.Name.Name
			}
			imports[name] = p
		}
		ast.Inspect(af, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok || !ts.Assign.IsValid() || !ts.Name.IsExported() {
				return true
			}
			if sel, ok := ts.Type.(*ast.SelectorExpr); ok {
				if x, ok := sel.X.(*ast.Ident); ok && strings.HasPrefix(imports[x.Name], modulePath+"/") {
					p := imports[x.Name]
					if reached[p] == nil {
						reached[p] = map[string]bool{}
					}
					reached[p][sel.Sel.Name] = true
				}
			}
			return true
		})
	}
	if len(reached) == 0 {
		t.Fatal("found no aliased types: the parse is wrong")
	}

	// Every type of the same package an aliased type reaches is part of the surface too.
	word := regexp.MustCompile(`\b[A-Z][A-Za-z0-9_]*\b`)
	paths := make([]string, 0, len(reached))
	for p := range reached {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	for _, p := range paths {
		types := packageTypes(t, p)
		docs := map[string]string{}
		queue := make([]string, 0, len(reached[p]))
		for n := range reached[p] {
			queue = append(queue, n)
		}
		for len(queue) > 0 {
			n := queue[0]
			queue = queue[1:]
			if _, done := docs[n]; done {
				continue
			}
			docs[n] = goDoc(t, p, n)
			if !strings.Contains(p, "/internal/") {
				continue // client is a public package with its own stability: its aliased types alone are this one's
			}
			docs[n] = withoutFuncs(docs[n])
			for _, w := range word.FindAllString(declarations(docs[n]), -1) {
				if types[w] {
					if _, done := docs[w]; !done {
						queue = append(queue, w)
					}
				}
			}
		}
		names := make([]string, 0, len(docs))
		for n := range docs {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			out.WriteString("\n==== " + p + "." + n + "\n")
			out.WriteString(docs[n])
		}
	}
	return out.Bytes()
}

// withoutFuncs is go doc output of a type without the package's functions it lists after the type (those that return it): a
// function's line and the text under it, up to the next declaration. Methods stay.
func withoutFuncs(doc string) string {
	var b strings.Builder
	skip := false
	for _, l := range strings.SplitAfter(doc, "\n") {
		if l != "" && !strings.ContainsAny(l[:1], " \t\n") {
			skip = strings.HasPrefix(l, "func ") && !strings.HasPrefix(l, "func (")
		}
		if !skip {
			b.WriteString(l)
		}
	}
	return b.String()
}

func TestWithoutFuncs(t *testing.T) {
	doc := "package token // import \"x\"\n\ntype Envelope struct {\n\tPayload string\n}\n    An Envelope.\n\n" +
		"func Sign(k Key) (Envelope, error)\n    Sign signs.\n\n    More.\n\nfunc (e Envelope) Check() Claims\n    Check checks.\n\n"
	want := "package token // import \"x\"\n\ntype Envelope struct {\n\tPayload string\n}\n    An Envelope.\n\n" +
		"func (e Envelope) Check() Claims\n    Check checks.\n\n"
	if got := withoutFuncs(doc); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

// declarations is go doc output without its comment lines (indented four spaces), so a type named only in prose is
// not followed.
func declarations(doc string) string {
	var b strings.Builder
	for _, l := range strings.Split(doc, "\n") {
		if !strings.HasPrefix(l, "    ") {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

// packageTypes is the exported type names declared in the package at import path p (non-test files).
func packageTypes(t *testing.T, p string) map[string]bool {
	t.Helper()
	dir := filepath.Join("..", "..", strings.TrimPrefix(p, modulePath+"/"))
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go files for %s in %s: %v", p, dir, err)
	}
	types := map[string]bool{}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.TYPE {
				for _, s := range g.Specs {
					if ts := s.(*ast.TypeSpec); ts.Name.IsExported() {
						types[ts.Name.Name] = true
					}
				}
			}
		}
	}
	return types
}

func goDoc(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("go", append([]string{"doc", "-all"}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("go doc %v: %v\n%s", args, err, stderr.String())
	}
	return string(b)
}

// firstDiff shows where two texts first differ, a few lines either side.
func firstDiff(want, got []byte) string {
	w, g := strings.Split(string(want), "\n"), strings.Split(string(got), "\n")
	i := 0
	for i < len(w) && i < len(g) && w[i] == g[i] {
		i++
	}
	lo := max(i-3, 0)
	var b strings.Builder
	b.WriteString("first difference at line " + strconv.Itoa(i+1) + "\n--- golden\n")
	b.WriteString(strings.Join(w[lo:min(i+4, len(w))], "\n"))
	b.WriteString("\n+++ now\n")
	b.WriteString(strings.Join(g[lo:min(i+4, len(g))], "\n"))
	return b.String()
}
