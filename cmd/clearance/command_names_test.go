package main

import (
	"bytes"
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/cli"
)

// namedCommand is a command as a message names it: `clearance login`, or "run clearance chain clear-suspect". The person commands
// print the program's own name (%s), which can be clr.
var namedCommand = regexp.MustCompile("(?:`|\\brun )(clearance|clr|%s) ([a-z][a-z-]*)(?: ([a-z][a-z-]*))?")

// Every command that a message tells somebody to run exists: in the strings of the program and of the components that send people to it.
func TestMessagesNameOnlyCommandsThatExist(t *testing.T) {
	var usage bytes.Buffer
	cli.Main(context.Background(), nil, &usage, &usage)
	have := map[string]bool{}
	for _, ln := range strings.Split(usage.String(), "\n") {
		if strings.HasPrefix(ln, "  ") && len(ln) > 24 { // "  %-22s %s"
			have[strings.TrimSpace(ln[2:24])] = true
		}
	}
	if !have["login"] || !have["chain clear-suspect"] {
		t.Fatalf("the usage is read wrongly: %v", have)
	}
	named := 0
	for _, root := range []string{"../../cmd", "../../internal", "../../providers"} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == "testdata" {
				return fs.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				text, err := strconv.Unquote(lit.Value)
				if err != nil {
					return true
				}
				for _, m := range namedCommand.FindAllStringSubmatch(text, -1) {
					if m[1] == "%s" && filepath.Base(filepath.Dir(p)) != "personcli" {
						continue // another program's name
					}
					named++
					if !have[m[2]] && !have[m[2]+" "+m[3]] && !strings.Contains(text, "`clearance doctor` is not built yet") {
						t.Errorf("%s names the command %q, which does not exist", p, strings.TrimSpace(m[2]+" "+m[3]))
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if named < 20 {
		t.Errorf("only %d commands found in the messages: the search no longer finds them", named)
	}
}
