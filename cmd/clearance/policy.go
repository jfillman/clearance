package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/jfillman/clearance/internal/bundles"
	"github.com/jfillman/clearance/internal/cli"
	"github.com/jfillman/clearance/internal/decide"
)

func init() {
	cli.Register(cli.Command{Name: "policy check", Summary: "beta: check policy bundles offline, as the core of this version loads them; exit 0 only when it would accept them: [--source NAME=FILE]... [--without-sources] <bundle.json>...", Run: policyCheck})
}

const policyCheckUsage = "usage: clearance policy check [--source NAME=FILE]... [--without-sources] <bundle.json>..."

// sourceFiles is the repeated --source NAME=FILE flag.
type sourceFiles map[string]string

func (s sourceFiles) String() string { return "" }

func (s sourceFiles) Set(v string) error {
	name, file, ok := strings.Cut(v, "=")
	if !ok || name == "" || file == "" {
		return fmt.Errorf("%q is not NAME=FILE", v)
	}
	if _, dup := s[name]; dup {
		return fmt.Errorf("source %q is given twice", name)
	}
	s[name] = file
	return nil
}

// policyCheck is `clearance policy check` (V-9). bundles.Check loads and compiles the bundles with the core's own
// code; this prints what it found. It reads its arguments and the files they name: no variable, network or database.
func policyCheck(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, policyCheckUsage) }
	sources := sourceFiles{}
	fs.Var(sources, "source", "a local copy of a source the bundles name, as NAME=FILE; repeat it for each source")
	without := fs.Bool("without-sources", false, "check without the sources that are not given, and say what was not checked")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	files := fs.Args()
	if len(files) == 0 {
		fs.Usage()
		return 2
	}
	for _, f := range files {
		if strings.HasPrefix(f, "-") {
			fmt.Fprintf(stderr, "policy check: %s comes after a bundle file: flags go first\n", f)
			fs.Usage()
			return 2
		}
	}
	eng, bs, err := bundles.Check(ctx, files, sources, *without)
	if err != nil {
		fmt.Fprintf(stdout, "FAIL %v\n", err)
		var missing *bundles.NoSourceError
		if errors.As(err, &missing) {
			fmt.Fprintf(stderr, "policy check: give a local copy with --source %s=FILE, or check the rest with --without-sources\n", missing.Name)
			return 1
		}
		fmt.Fprintln(stderr, "policy check: the core would refuse these bundles and would not start")
		return 1
	}
	named := map[string]bool{}
	for _, b := range bs {
		for _, s := range b.Spec.Sources {
			named[s.Name] = true
		}
	}
	var unknown []string
	for name := range sources {
		if !named[name] {
			unknown = append(unknown, name)
		}
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		fmt.Fprintf(stderr, "policy check: no bundle names the source %s given with --source\n", strings.Join(unknown, ", "))
		return 2
	}
	costs := eng.RuleCosts()
	for i, b := range bs {
		printBundle(stdout, files[i], b, costs)
	}
	return 0
}

// printBundle prints one accepted bundle: its identity, its highest rule cost beside the limit, its sources, and what
// was not checked because a source was not given.
func printBundle(w io.Writer, file string, b *decide.Bundle, costs []decide.RuleCost) {
	fmt.Fprintf(w, "ok   %s version %s digest %s (%s)\n", b.Spec.Name, b.Spec.Version, b.Digest, file)
	var top decide.RuleCost
	n := 0
	for _, c := range costs {
		if c.Bundle != b.Spec.Name {
			continue
		}
		if n++; n == 1 || c.Cost > top.Cost {
			top = c
		}
	}
	if n == 0 {
		fmt.Fprintf(w, "  rules         none\n")
	} else {
		fmt.Fprintf(w, "  rules         %d, highest worst-case cost %d of %d (rule %s)\n", n, top.Cost, decide.MaxRuleCost, top.Rule)
	}
	for _, s := range b.Sources {
		fmt.Fprintf(w, "  source        %s version %d (%s)\n", s.Name, s.Version, s.Location)
	}
	for _, u := range b.Unavailable {
		what := "that its version is one the bundle accepts"
		var docs []string
		for _, d := range b.Spec.Documents {
			if d.Rules.Source == u.Name {
				docs = append(docs, d.Name)
			}
		}
		if len(docs) > 0 {
			what += ", and the rules it holds for: " + strings.Join(docs, ", ")
		}
		fmt.Fprintf(w, "  NOT CHECKED   source %s: %s\n", u.Name, what)
	}
	if b.Degraded() {
		fmt.Fprintf(w, "  NOT CHECKED   the digest above is without those sources; the core's will differ\n")
	}
}
